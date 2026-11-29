use spidertron_core::http::{decoded_body_view, find_header_end, parse_raw_response};
use spidertron_node::{NodeConfig, RunningNode};
use spidertron_proxy::wire::read_raw_http_response;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

async fn http_call(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    actor: Option<&str>,
    task: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if let Some(a) = actor {
        req.push_str(&format!("X-Spidertron-Actor: {a}\r\nX-Spidertron-Actor-Kind: agent\r\n"));
    }
    if let Some(tid) = task {
        req.push_str(&format!("X-Spidertron-Task: {tid}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
            b.len()
        ));
    } else {
        req.push_str("\r\n");
    }
    s.write_all(req.as_bytes()).await.unwrap();
    let mut leftover = Vec::new();
    let raw = read_raw_http_response(&mut s, &mut leftover, method).await.unwrap();
    let parsed = parse_raw_response(&raw).unwrap();
    let off = find_header_end(&raw).map(|(_, o, _)| o).unwrap_or(raw.len());
    let decoded = decoded_body_view(&raw, &parsed.headers, off);
    (parsed.status_code, String::from_utf8_lossy(&decoded).to_string())
}

#[tokio::test]
async fn control_api_enforces_auth_isolates_projects_and_audits_attributed_actions() {
    let token = "test-secret-token";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "default".into(),
        no_auto_update: true,
    })
    .await
    .unwrap();

    // Unauthenticated health works; unauthenticated status is rejected (401)
    let (h_code, _) = http_call(node.api_addr, "GET", "/api/health", None, None, None, None).await;
    assert_eq!(h_code, 200);
    let (u_code, _) = http_call(node.api_addr, "GET", "/api/status", None, None, None, None).await;
    assert_eq!(u_code, 401);

    // Authenticated status succeeds and exposes local Ed25519 node identity
    let (s_code, s_body) = http_call(node.api_addr, "GET", "/api/status", Some(token), None, None, None).await;
    assert_eq!(s_code, 200);
    let status: serde_json::Value = serde_json::from_str(&s_body).unwrap();
    assert!(status["node_id"].as_str().unwrap().starts_with("ed25519:"));
    assert_eq!(status["storage_backend"], "sqlite");

    // Authenticated /api/update reports running build metadata and auto_update_enabled=false
    let (up_code, up_body) = http_call(node.api_addr, "GET", "/api/update", Some(token), None, None, None).await;
    assert_eq!(up_code, 200);
    let up_status: serde_json::Value = serde_json::from_str(&up_body).unwrap();
    assert_eq!(up_status["running_version"], spidertron_core::build_info::VERSION);
    assert_eq!(up_status["auto_update_enabled"], false);
    assert_eq!(up_status["phase"], "idle");

    // CORS preflight from Tauri custom-protocol origin must explicitly echo Authorization header
    {
        let mut s = TcpStream::connect(node.api_addr).await.unwrap();
        let preflight = format!(
            "OPTIONS /api/status HTTP/1.1\r\n\
             Host: {}\r\n\
             Origin: tauri://localhost\r\n\
             Access-Control-Request-Method: GET\r\n\
             Access-Control-Request-Headers: authorization, x-spidertron-actor, x-spidertron-actor-kind\r\n\
             Connection: close\r\n\r\n",
            node.api_addr
        );
        s.write_all(preflight.as_bytes()).await.unwrap();
        let mut leftover = Vec::new();
        let raw = read_raw_http_response(&mut s, &mut leftover, "OPTIONS")
            .await
            .unwrap();
        let parsed = parse_raw_response(&raw).unwrap();
        assert_eq!(parsed.status_code, 200);
        let raw_lower = String::from_utf8_lossy(&raw).to_ascii_lowercase();
        assert!(
            raw_lower.contains("access-control-allow-origin: tauri://localhost"),
            "missing mirrored ACAO header: {raw_lower}"
        );
        assert!(
            raw_lower.contains("access-control-allow-headers:") && raw_lower.contains("authorization"),
            "CORS preflight must explicitly permit Authorization header: {raw_lower}"
        );
    }

    // Create isolated project + task attributed to Fabian
    let (p_code, p_body) = http_call(
        node.api_addr,
        "POST",
        "/api/projects",
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"name":"eng-1","description":"Engagement 1","activate":true}"#),
    )
    .await;
    assert_eq!(p_code, 200);
    let proj: serde_json::Value = serde_json::from_str(&p_body).unwrap();
    let pid = proj["id"].as_str().unwrap().to_string();

    let (t_code, t_body) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/tasks"),
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"title":"Enumerate API","external_ref":"ISSUE-7","activate":true}"#),
    )
    .await;
    assert_eq!(t_code, 200);
    let task: serde_json::Value = serde_json::from_str(&t_body).unwrap();
    let tid = task["id"].as_str().unwrap().to_string();

    // Verify actions ledger captured named attribution and task linkage
    let (a_code, a_body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/actions?actor_name=fabian"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(a_code, 200);
    let actions: serde_json::Value = serde_json::from_str(&a_body).unwrap();
    let arr = actions.as_array().unwrap();
    assert!(arr.len() >= 2);
    assert!(arr.iter().any(|a| a["action_type"] == "task.create" && a["task_id"] == tid));

    // Export CA PEM works
    let (ca_code, ca_pem) = http_call(node.api_addr, "GET", "/api/ca.pem", Some(token), None, None, None).await;
    assert_eq!(ca_code, 200);
    assert!(ca_pem.contains("BEGIN CERTIFICATE"));

    // Decoder API pipeline works
    let (d_code, d_body) = http_call(
        node.api_addr,
        "POST",
        "/api/decoder/apply",
        Some(token),
        None,
        None,
        Some(r#"{"input_text":"spidertron","ops":["base64_encode","url_encode"]}"#),
    )
    .await;
    assert_eq!(d_code, 200);
    assert!(d_body.contains("c3BpZGVydHJvbg%3D%3D"));

    node.shutdown();
}
