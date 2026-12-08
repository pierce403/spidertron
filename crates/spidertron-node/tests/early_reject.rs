//! An early Control API rejection (401, 403, 426) must reach a client that sent a request body.
//!
//! The node closes a `Connection: close` request after answering. If the body is still unread at
//! that moment the OS sends a reset, which discards the answer the client has not read yet (the
//! client then sees "connection reset" or, on Windows, os error 10053 instead of the status).

use spidertron_node::{NodeConfig, RunningNode};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Sends one request with a JSON body, waits so the node answers and closes before anything is
/// read, then returns the status line it received (or the read error).
async fn send_then_read_late(addr: std::net::SocketAddr, path: &str, extra_headers: &str) -> Result<String, String> {
    let body = format!("{{\"name\":\"{}\"}}", "x".repeat(2000));
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n{extra_headers}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    // Head and body in separate writes, as the CLI sends them: the node can decide on the head
    // alone, so the body may arrive after it has answered.
    let mut s = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    s.write_all(head.as_bytes()).await.map_err(|e| e.to_string())?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = s.write_all(body.as_bytes()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out).to_string();
    Ok(text.lines().next().unwrap_or_default().to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_rejections_are_readable_after_a_request_body() {
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some("early-reject-root".into()),
        upstream_proxy: None,
        default_project_name: "early".into(),
        no_auto_update: true,
        discovery: None,
    })
    .await
    .unwrap();

    let cases = [
        ("bad token", "Authorization: Bearer not-a-token\r\nX-Spidertron-API-Version: 1\r\n", "401"),
        ("unsupported API version", "Authorization: Bearer early-reject-root\r\nX-Spidertron-API-Version: 999\r\n", "426"),
    ];
    for (label, headers, status) in cases {
        for _ in 0..3 {
            let line = send_then_read_late(node.api_addr, "/api/agents", headers).await;
            assert!(
                line.as_ref().is_ok_and(|l| l.contains(status)),
                "{label}: expected HTTP {status}, got {line:?}"
            );
        }
    }
    node.shutdown();
}
