//! One-time passwords inside session workflows, and decoding a captured body from the CLI.

use spidertron_core::http::{decoded_body_view, find_header_end, parse_raw_response};
use spidertron_node::{NodeConfig, RunningNode};
use spidertron_proxy::wire::read_raw_http_response;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn http_call(addr: std::net::SocketAddr, method: &str, path: &str, token: &str, body: Option<&str>) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAuthorization: Bearer {token}\r\n");
    match body {
        Some(b) => req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}", b.len())),
        None => req.push_str("\r\n"),
    }
    s.write_all(req.as_bytes()).await.unwrap();
    let mut leftover = Vec::new();
    let raw = read_raw_http_response(&mut s, &mut leftover, method).await.unwrap();
    let parsed = parse_raw_response(&raw).unwrap();
    let off = find_header_end(&raw).map(|(_, o, _)| o).unwrap_or(raw.len());
    (parsed.status_code, String::from_utf8_lossy(&decoded_body_view(&raw, &parsed.headers, off)).to_string())
}

/// Base32 of "12345678901234567890", the RFC 6238 test secret.
const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// The codes the fixture accepts: the current or previous step of the RFC 6238 secret. The HOTP
/// function itself is pinned by the RFC 4226 and RFC 6238 known-answer tests in spidertron-core.
fn expected_codes() -> Vec<String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    [now / 30, now / 30 - 1]
        .iter()
        .map(|counter| spidertron_core::totp::hotp(b"12345678901234567890", *counter, 6, spidertron_core::totp::OtpAlgorithm::Sha1))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn totp_placeholder_is_computed_at_send_time_and_the_seed_stays_local() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = target.local_addr().unwrap().port();
    let seen: Arc<Mutex<Vec<(String, bool)>>> = Arc::default();
    let seen_srv = Arc::clone(&seen);
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = target.accept().await {
            let seen = Arc::clone(&seen_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let code = req.split("otp=").nth(1).map(|r| r.chars().take_while(|c| c.is_ascii_digit()).collect::<String>()).unwrap_or_default();
                let ok = expected_codes().contains(&code);
                seen.lock().unwrap().push((req, ok));
                let body = if ok { "welcome" } else { "bad code" };
                let status = if ok { "200 OK" } else { "401 Unauthorized" };
                let resp = format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let token = "rec-tokens";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "totp".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();
    let (_, st) = http_call(node.api_addr, "GET", "/api/status", token, None).await;
    let pid = serde_json::from_str::<serde_json::Value>(&st).unwrap()["active_project_id"].as_str().unwrap().to_string();

    let workspace = serde_json::json!({
        "sessions": [{
            "id": "mfa-user",
            "name": "MFA user",
            "vars": [{ "key": "mfa", "value": SEED, "is_secret": true }]
        }]
    });
    let (code, body) = http_call(node.api_addr, "PUT", &format!("/api/projects/{pid}/sessions/workspace"), token, Some(&workspace.to_string())).await;
    assert_eq!(code, 200, "{body}");

    let raw = format!("POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\nConnection: close\r\n\r\nuser=alice&otp={{{{totp:mfa}}}}");
    let mut exchange_ids = Vec::new();
    for _ in 0..2 {
        let req = serde_json::json!({
            "target_host": "127.0.0.1", "target_port": port, "use_tls": false,
            "raw_request_text": raw, "session_id": "mfa-user"
        });
        let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"), token, Some(&req.to_string())).await;
        assert_eq!(code, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        exchange_ids.push(v["exchange"]["id"].as_str().unwrap().to_string());
    }
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    for (req, accepted) in &requests {
        assert!(accepted, "the fixture accepted the generated code: {req}");
        assert!(!req.contains("{{totp:"), "the placeholder was expanded: {req}");
        assert!(!req.contains(SEED), "the seed never leaves the node");
        assert!(req.contains("Content-Length: 21\r\n") || req.contains("content-length: 21\r\n"), "Content-Length was repaired for the 6-digit code: {req}");
    }

    // The seed is not in the stored exchange, the workspace read-back, or the action ledger.
    for id in &exchange_ids {
        let (_, detail) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges/{id}"), token, None).await;
        assert!(!detail.contains(SEED), "stored exchange leaks the seed");
    }
    let (_, ws) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sessions/workspace"), token, None).await;
    assert!(!ws.contains(SEED), "the workspace is returned redacted: {ws}");
    let (_, actions) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/actions"), token, None).await;
    assert!(!actions.contains(SEED), "the action ledger leaks the seed");

    srv.abort();
    node.shutdown();
}
