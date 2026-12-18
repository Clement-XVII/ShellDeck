//! Bout en bout : le binaire `shelldeck-mcp` lancé comme le ferait un client MCP, relié à un
//! canal `agentlink` servi dans le processus de test.

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use shelldeck_core::agentlink::{self, LinkHandler, LinkRequest, LinkResponse, PeerInfo};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::watch;

struct Broker;

#[async_trait]
impl LinkHandler for Broker {
    async fn call(&self, peer: &PeerInfo, req: LinkRequest) -> LinkResponse {
        if req.token.as_str() != "jeton-e2e" {
            return LinkResponse::failure(req.id, "jeton refusé");
        }
        LinkResponse::success(req.id, json!({ "tool": req.tool, "peer_exe": peer.exe }))
    }
}

#[tokio::test]
async fn binaire_de_bout_en_bout() {
    #[cfg(windows)]
    let (ep, _dir) = (format!(r"\\.\pipe\shelldeck-mcp-e2e-{}", uuid::Uuid::new_v4().simple()), ());
    #[cfg(unix)]
    let (ep, _dir) = {
        let d = tempfile::tempdir().unwrap();
        (d.path().join("run").join("agent.sock").to_string_lossy().into_owned(), d)
    };
    let (stop, rx) = watch::channel(false);
    let e = ep.clone();
    let server = tokio::spawn(async move { agentlink::serve(&e, Arc::new(Broker), rx).await });
    for _ in 0..100 {
        if agentlink::connect(&ep).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let mut child = Command::new(env!("CARGO_BIN_EXE_shelldeck-mcp"))
        .arg("--endpoint")
        .arg(&ep)
        .env("SHELLDECK_AGENT_TOKEN", "jeton-e2e")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

    let mut send = async |msg: Value| {
        let mut b = serde_json::to_vec(&msg).unwrap();
        b.push(b'\n');
        stdin.write_all(&b).await.unwrap();
        stdin.flush().await.unwrap();
    };
    send(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "e2e", "version": "0" } } }))
    .await;
    send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })).await;
    send(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })).await;
    send(json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "list_runbooks", "arguments": {} } })).await;

    let mut got = Vec::new();
    while got.len() < 3 {
        let line = tokio::time::timeout(Duration::from_secs(20), lines.next_line()).await.unwrap().unwrap().unwrap();
        got.push(serde_json::from_str::<Value>(&line).unwrap());
    }
    got.sort_by_key(|m| m["id"].as_u64());
    assert_eq!(got[0]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(got[1]["result"]["tools"].as_array().unwrap().len(), 7);
    assert_eq!(got[2]["result"]["isError"], false);
    let text = got[2]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("list_runbooks"));
    // Le pair vu par ShellDeck est bien le binaire shelldeck-mcp.
    assert!(text.contains("shelldeck-mcp"), "{text}");

    // Fermeture de l'entrée : le processus se termine de lui-même.
    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait()).await.unwrap().unwrap();
    assert!(status.success());
    let mut err = String::new();
    tokio::io::AsyncReadExt::read_to_string(&mut child.stderr.take().unwrap(), &mut err).await.unwrap();
    assert!(!err.contains("jeton-e2e"));

    stop.send(true).unwrap();
    server.await.unwrap().unwrap();
}
