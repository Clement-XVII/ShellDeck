use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::AsyncWriteExt;

use super::*;

/// Gestionnaire de test : renvoie l'outil, les arguments et l'identité du pair.
struct Echo;

#[async_trait]
impl LinkHandler for Echo {
    async fn call(&self, peer: &PeerInfo, req: LinkRequest) -> LinkResponse {
        if req.tool == "slow" {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        if req.tool == "big" {
            return LinkResponse::success(req.id, json!("x".repeat(MAX_RESPONSE_BYTES + 10)));
        }
        if req.token.as_str() != "jeton-secret" {
            return LinkResponse::failure(req.id, "jeton refusé");
        }
        LinkResponse::success(req.id, json!({ "tool": req.tool, "args": req.args, "peer": peer }))
    }
}

struct Server {
    endpoint: String,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<()>>,
    _dir: Option<tempfile::TempDir>,
}

fn test_endpoint() -> (String, Option<tempfile::TempDir>) {
    #[cfg(windows)]
    {
        (format!(r"\\.\pipe\shelldeck-agent-test-{}", uuid::Uuid::new_v4().simple()), None)
    }
    #[cfg(unix)]
    {
        let dir = tempfile::tempdir().unwrap();
        let ep = dir.path().join("run").join("agent-test.sock").to_string_lossy().into_owned();
        (ep, Some(dir))
    }
}

async fn start(limits: LinkLimits) -> Server {
    let (endpoint, dir) = test_endpoint();
    let (stop, rx) = watch::channel(false);
    let ep = endpoint.clone();
    let task = tokio::spawn(async move { serve_with_limits(&ep, Arc::new(Echo), rx, limits).await });
    // Attend que le point d'écoute existe.
    for _ in 0..100 {
        if connect(&endpoint).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Server { endpoint, stop, task, _dir: dir }
}

async fn raw(client: &mut LinkClient, bytes: &[u8]) -> Option<LinkResponse> {
    client.exchange(bytes).await.unwrap().map(|l| serde_json::from_slice(&l).unwrap())
}

#[tokio::test]
async fn aller_retour() {
    let srv = start(LinkLimits::default()).await;
    let mut c = connect(&srv.endpoint).await.unwrap();
    assert_eq!(c.server_peer().pid, Some(std::process::id()));
    let r = c.call("list_hosts", json!({ "tag": "web" }), "jeton-secret").await.unwrap();
    assert!(r.ok, "{r:?}");
    assert_eq!(r.id, 1);
    assert_eq!(r.result["tool"], "list_hosts");
    assert_eq!(r.result["args"]["tag"], "web");
    let peer: PeerInfo = serde_json::from_value(r.result["peer"].clone()).unwrap();
    assert_eq!(peer.pid, Some(std::process::id()));
    assert_eq!(peer.user.as_deref(), Some(current_user().as_str()));
    #[cfg(any(windows, target_os = "linux"))]
    assert!(peer.exe.is_some());
    // Seconde requête sur la même connexion, mauvais jeton.
    let r = c.call("list_hosts", json!({}), "faux").await.unwrap();
    assert!(!r.ok);
    assert_eq!(r.id, 2);
    srv.stop.send(true).unwrap();
    srv.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn requete_trop_grosse_refusee() {
    let srv = start(LinkLimits::default()).await;
    let mut c = connect(&srv.endpoint).await.unwrap();
    // Côté client : refus avant envoi.
    let e = c.call("x", json!("a".repeat(MAX_REQUEST_BYTES)), "jeton-secret").await.unwrap_err();
    assert!(e.to_string().contains("volumineuse"));
    // Côté serveur : ligne brute trop longue → erreur puis fermeture.
    let mut line = vec![b'a'; MAX_REQUEST_BYTES + 100];
    line.push(b'\n');
    let r = raw(&mut c, &line).await.unwrap();
    assert!(!r.ok);
    assert!(r.error.unwrap().contains("volumineuse"));
    assert!(c.exchange(b"{}\n").await.map(|l| l.is_none()).unwrap_or(true));
    srv.stop.send(true).unwrap();
    srv.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn json_invalide_donne_une_erreur() {
    let srv = start(LinkLimits::default()).await;
    let mut c = connect(&srv.endpoint).await.unwrap();
    let r = raw(&mut c, b"pas du json\n").await.unwrap();
    assert!(!r.ok);
    assert_eq!(r.id, 0);
    // Champ manquant : l'identifiant est repris, le jeton n'apparaît pas dans l'erreur.
    let r = raw(&mut c, b"{\"id\":7,\"token\":\"jeton-secret\"}\n").await.unwrap();
    assert!(!r.ok);
    assert_eq!(r.id, 7);
    assert!(!r.error.unwrap().contains("jeton-secret"));
    // La connexion reste utilisable.
    let r = c.call("ping", json!(null), "jeton-secret").await.unwrap();
    assert!(r.ok);
    srv.stop.send(true).unwrap();
    srv.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn reponse_trop_grosse_remplacee() {
    let srv = start(LinkLimits::default()).await;
    let mut c = connect(&srv.endpoint).await.unwrap();
    let r = c.call("big", json!({}), "jeton-secret").await.unwrap();
    assert!(!r.ok);
    assert!(r.error.unwrap().contains("volumineuse"));
    srv.stop.send(true).unwrap();
    srv.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn arret_propre() {
    let srv = start(LinkLimits::default()).await;
    let mut c = connect(&srv.endpoint).await.unwrap();
    // Un appel long en cours est interrompu par l'arrêt.
    let pending = tokio::spawn(async move { c.call("slow", json!({}), "jeton-secret").await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    srv.stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), srv.task).await.unwrap().unwrap().unwrap();
    let r = tokio::time::timeout(Duration::from_secs(2), pending).await.unwrap().unwrap();
    assert!(r.is_err());
    assert!(connect(&srv.endpoint).await.is_err());
    #[cfg(unix)]
    assert!(!std::path::Path::new(&srv.endpoint).exists());
}

#[tokio::test]
async fn second_serveur_refuse() {
    let srv = start(LinkLimits::default()).await;
    let (_tx, rx) = watch::channel(false);
    let r = tokio::time::timeout(Duration::from_secs(2), serve(&srv.endpoint, Arc::new(Echo), rx)).await.unwrap();
    assert!(r.is_err(), "le nom du canal ne doit pas pouvoir être pris deux fois");
    // Le premier serveur fonctionne toujours.
    let mut c = connect(&srv.endpoint).await.unwrap();
    assert!(c.call("a", json!({}), "jeton-secret").await.unwrap().ok);
    srv.stop.send(true).unwrap();
    srv.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn plafond_de_connexions_et_inactivite() {
    let limits = LinkLimits { max_connections: 1, idle_timeout: Duration::from_millis(300), ..LinkLimits::default() };
    let srv = start(limits).await;
    // `start` a déjà ouvert et fermé une connexion de sonde : on laisse le créneau se libérer.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut a = connect(&srv.endpoint).await.unwrap();
    assert!(a.call("a", json!({}), "jeton-secret").await.unwrap().ok);
    let mut b = connect(&srv.endpoint).await.unwrap();
    let r = b.call("b", json!({}), "jeton-secret").await.unwrap();
    assert!(!r.ok);
    assert!(r.error.unwrap().contains("trop de connexions"));
    // Inactivité : la connexion A est fermée par le serveur.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(a.call("a", json!({}), "jeton-secret").await.is_err());
    srv.stop.send(true).unwrap();
    srv.task.await.unwrap().unwrap();
}

#[test]
fn jeton_absent_du_debug() {
    let req = LinkRequest { id: 1, token: Zeroizing::new("jeton-secret".into()), tool: "t".into(), args: json!({}) };
    assert!(!format!("{req:?}").contains("jeton-secret"));
}

#[test]
fn point_d_ecoute_par_defaut() {
    let dir = tempfile::tempdir().unwrap();
    let a = default_endpoint(dir.path());
    assert_eq!(a, default_endpoint(dir.path()));
    let other = tempfile::tempdir().unwrap();
    assert_ne!(a, default_endpoint(other.path()));
    #[cfg(windows)]
    {
        let suffix = a.strip_prefix(r"\\.\pipe\shelldeck-agent-").unwrap();
        assert_eq!(suffix.len(), 16);
        assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));
    }
    #[cfg(unix)]
    assert!(a.ends_with(".sock") && a.contains("agent-"));
}

#[tokio::test]
async fn client_parti_annule_l_appel() {
    let srv = start(LinkLimits::default()).await;
    let mut c = connect(&srv.endpoint).await.unwrap();
    c.stream.get_mut().write_all(b"{\"id\":1,\"token\":\"jeton-secret\",\"tool\":\"slow\",\"args\":{}}\n").await.unwrap();
    drop(c);
    // L'arrêt reste immédiat même avec un appel abandonné.
    tokio::time::sleep(Duration::from_millis(100)).await;
    srv.stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), srv.task).await.unwrap().unwrap().unwrap();
}
