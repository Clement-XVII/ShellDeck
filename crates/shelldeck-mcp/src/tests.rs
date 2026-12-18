use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use shelldeck_core::agentlink::{self, LinkHandler, LinkRequest, LinkResponse, PeerInfo};
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::*;

/// Faux courtier : vérifie le jeton et renvoie l'appel reçu.
struct FakeBroker;

#[async_trait]
impl LinkHandler for FakeBroker {
    async fn call(&self, peer: &PeerInfo, req: LinkRequest) -> LinkResponse {
        if req.token.as_str() != "jeton-test" {
            return LinkResponse::failure(req.id, "jeton refusé");
        }
        match req.tool.as_str() {
            "list_hosts" => LinkResponse::success(req.id, json!([{ "name": "web-01" }])),
            "check_status" => LinkResponse::success(req.id, json!(format!("{} : en ligne (pid {:?})", req.args["host"].as_str().unwrap_or(""), peer.pid))),
            "run_command" => LinkResponse::failure(req.id, "refusé : hôte hors périmètre"),
            _ => LinkResponse::success(req.id, json!({ "tool": req.tool, "args": req.args })),
        }
    }
}

fn test_endpoint() -> (String, Option<tempfile::TempDir>) {
    #[cfg(windows)]
    {
        (format!(r"\\.\pipe\shelldeck-mcp-test-{}", uuid::Uuid::new_v4().simple()), None)
    }
    #[cfg(unix)]
    {
        let dir = tempfile::tempdir().unwrap();
        let ep = dir.path().join("run").join("agent.sock").to_string_lossy().into_owned();
        (ep, Some(dir))
    }
}

async fn start_broker() -> (String, watch::Sender<bool>, Option<tempfile::TempDir>) {
    let (ep, dir) = test_endpoint();
    let (tx, rx) = watch::channel(false);
    let e = ep.clone();
    tokio::spawn(async move { agentlink::serve(&e, Arc::new(FakeBroker), rx).await });
    for _ in 0..100 {
        if agentlink::connect(&ep).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (ep, tx, dir)
}

fn req(id: u64, method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

fn text(resp: &Value) -> &str {
    resp["result"]["content"][0]["text"].as_str().unwrap()
}

#[tokio::test]
async fn initialize_liste_et_appel() {
    let (ep, stop, _dir) = start_broker().await;
    let srv = McpServer::new(ep, Some(Zeroizing::new("jeton-test".into())));

    let r = srv
        .handle(req(1, "initialize", json!({ "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "t", "version": "1" } })))
        .await
        .unwrap();
    assert_eq!(r["id"], 1);
    assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
    assert!(r["result"]["capabilities"]["tools"].is_object());
    assert_eq!(r["result"]["serverInfo"]["name"], "shelldeck-mcp");

    // Version inconnue : on propose la plus récente des révisions à poignée de main.
    let r = srv.handle(req(2, "initialize", json!({ "protocolVersion": "2099-01-01" }))).await.unwrap();
    assert_eq!(r["result"]["protocolVersion"], LEGACY_VERSIONS[0]);

    assert!(srv.handle(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })).await.is_none());

    let r = srv.handle(req(3, "tools/list", json!({}))).await.unwrap();
    let tools = r["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, tools::TOOL_NAMES);
    for t in tools {
        let d = t["description"].as_str().unwrap();
        assert!(d.contains("NON FIABLE") && d.contains("production") && d.contains("approbation"), "{d}");
        assert_eq!(t["inputSchema"]["type"], "object");
    }

    let r = srv.handle(req(4, "tools/call", json!({ "name": "list_hosts", "arguments": {} }))).await.unwrap();
    assert_eq!(r["result"]["isError"], false);
    assert!(text(&r).contains("web-01"));

    let r = srv.handle(req(5, "tools/call", json!({ "name": "check_status", "arguments": { "host": "web-01" } }))).await.unwrap();
    assert_eq!(r["result"]["isError"], false);
    assert!(text(&r).starts_with("web-01 : en ligne"));

    // Refus du courtier : isError, message relayé.
    let r = srv
        .handle(req(6, "tools/call", json!({ "name": "run_command", "arguments": { "host": "db", "command": "id" } })))
        .await
        .unwrap();
    assert_eq!(r["result"]["isError"], true);
    assert!(text(&r).contains("hors périmètre"));

    // Arguments invalides : erreur d'outil, sans appel au courtier.
    let r = srv.handle(req(7, "tools/call", json!({ "name": "get_facts", "arguments": {} }))).await.unwrap();
    assert_eq!(r["result"]["isError"], true);
    let r = srv
        .handle(req(8, "tools/call", json!({ "name": "run_command", "arguments": { "host": "a", "command": "id", "interpreter": "zsh" } })))
        .await
        .unwrap();
    assert_eq!(r["result"]["isError"], true);

    // Outil inconnu (ex. approbation) : erreur de protocole.
    let r = srv.handle(req(9, "tools/call", json!({ "name": "approve", "arguments": {} }))).await.unwrap();
    assert_eq!(r["error"]["code"], -32602);

    let r = srv.handle(req(10, "ping", json!({}))).await.unwrap();
    assert_eq!(r["result"], json!({}));
    let r = srv.handle(req(11, "resources/list", json!({}))).await.unwrap();
    assert_eq!(r["error"]["code"], -32601);

    stop.send(true).unwrap();
}

#[tokio::test]
async fn revision_moderne() {
    let (ep, stop, _dir) = start_broker().await;
    let srv = McpServer::new(ep, Some(Zeroizing::new("jeton-test".into())));
    let meta = |v: &str| json!({ "_meta": { "io.modelcontextprotocol/protocolVersion": v, "io.modelcontextprotocol/clientCapabilities": {} } });

    let r = srv.handle(req(1, "server/discover", meta(MODERN_VERSION))).await.unwrap();
    assert_eq!(r["result"]["resultType"], "complete");
    assert!(r["result"]["supportedVersions"].as_array().unwrap().contains(&json!(MODERN_VERSION)));
    assert_eq!(r["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], "shelldeck-mcp");

    let r = srv.handle(req(2, "server/discover", meta("1900-01-01"))).await.unwrap();
    assert_eq!(r["error"]["code"], -32022);
    assert_eq!(r["error"]["data"]["requested"], "1900-01-01");

    let mut p = meta(MODERN_VERSION);
    p["name"] = json!("list_hosts");
    let r = srv.handle(req(3, "tools/call", p)).await.unwrap();
    assert_eq!(r["result"]["resultType"], "complete");
    assert_eq!(r["result"]["isError"], false);
    stop.send(true).unwrap();
}

#[tokio::test]
async fn sans_jeton_ou_sans_shelldeck() {
    let (ep, stop, _dir) = start_broker().await;
    let srv = McpServer::new(ep.clone(), None);
    let r = srv.handle(req(1, "tools/call", json!({ "name": "list_hosts" }))).await.unwrap();
    assert_eq!(r["result"]["isError"], true);
    assert!(text(&r).contains(TOKEN_ENV));

    let srv = McpServer::new(ep.clone(), Some(Zeroizing::new("mauvais".into())));
    let r = srv.handle(req(2, "tools/call", json!({ "name": "list_hosts" }))).await.unwrap();
    assert_eq!(r["result"]["isError"], true);
    assert!(!text(&r).contains("mauvais"));

    stop.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let srv = McpServer::new(ep, Some(Zeroizing::new("jeton-test".into())));
    let r = srv.handle(req(3, "tools/call", json!({ "name": "list_hosts" }))).await.unwrap();
    assert_eq!(r["result"]["isError"], true);
    assert!(text(&r).contains("injoignable"));
    assert!(!format!("{srv:?}").contains("jeton-test"));
}

#[tokio::test]
async fn boucle_stdio() {
    let (ep, stop, _dir) = start_broker().await;
    let srv = Arc::new(McpServer::new(ep, Some(Zeroizing::new("jeton-test".into()))));
    let input = [
        "pas du json",
        "[]",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":"b","method":"tools/call","params":{"name":"list_hosts","arguments":{}}}"#,
        "",
    ]
    .join("\n");
    let mut out = Vec::new();
    let (w, mut r) = tokio::io::duplex(1 << 20);
    srv.run(input.as_bytes(), w).await.unwrap();
    tokio::io::AsyncReadExt::read_to_end(&mut r, &mut out).await.unwrap();
    let msgs: Vec<Value> = String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(msgs.len(), 4, "{msgs:?}");
    assert!(msgs.iter().any(|m| m["error"]["code"] == -32700));
    assert!(msgs.iter().any(|m| m["error"]["code"] == -32600));
    assert!(msgs.iter().any(|m| m["id"] == 1 && m["result"]["protocolVersion"] == "2025-11-25"));
    assert!(msgs.iter().any(|m| m["id"] == "b" && m["result"]["isError"] == false));
    stop.send(true).unwrap();
}

#[test]
fn validation_des_arguments() {
    let obj = |v: Value| v.as_object().unwrap().clone();
    assert!(tools::validate("list_hosts", &obj(json!({}))).is_ok());
    assert!(tools::validate("list_hosts", &obj(json!({ "x": 1 }))).is_err());
    assert!(tools::validate("run_command", &obj(json!({ "host": "a", "command": "ls", "timeout_secs": 30 }))).is_ok());
    assert!(tools::validate("run_command", &obj(json!({ "host": "a", "command": "ls", "timeout_secs": 0 }))).is_err());
    assert!(tools::validate("run_command", &obj(json!({ "host": "", "command": "ls" }))).is_err());
    assert!(tools::validate("run_runbook", &obj(json!({ "name": "svc", "params": { "svc": "nginx", "n": 2 } }))).is_ok());
    assert!(tools::validate("run_runbook", &obj(json!({ "name": "svc", "params": { "svc": ["a"] } }))).is_err());
}

#[test]
fn point_d_ecoute() {
    assert_eq!(resolve_endpoint(Some("x".into()), None), "x");
    let d = tempfile::tempdir().unwrap();
    assert_eq!(resolve_endpoint(None, Some(d.path().to_path_buf())), agentlink::default_endpoint(d.path()));
}
