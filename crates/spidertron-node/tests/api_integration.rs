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

#[tokio::test]
async fn sitemap_api_builds_tree_filters_scope_and_exports_endpoint_graph() {
    use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, ActorKind, TrafficSource};
    use spidertron_store::{FindingRecord, NewExchange};

    let token = "sitemap-token";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "sitemap-proj".into(),
        no_auto_update: true,
    })
    .await
    .unwrap();

    let pid = node.runtime.proxy_ctx.current_project_id();
    let attr = ActorAttribution::new("fabian", ActorKind::Agent, None);

    let seed = |host: &str, path: &str, query: &str, status: u16| -> String {
        let id = new_id();
        node.runtime
            .store
            .insert_exchange(&NewExchange {
                id: id.clone(),
                project_id: pid.clone(),
                scheme: "https".into(),
                host: host.into(),
                port: 443,
                method: "GET".into(),
                path: path.into(),
                query: query.into(),
                http_version: "HTTP/1.1".into(),
                status_code: Some(status),
                content_type: "text/html".into(),
                duration_ms: 5,
                req_raw: format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
                resp_raw: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
                req_headers: vec![],
                resp_headers: vec![],
                source: TrafficSource::Proxy,
                attribution: attr.clone(),
                parent_exchange_id: None,
                in_scope: true,
                intercepted: false,
                modified: false,
                is_websocket: false,
                tags: vec![],
                notes: String::new(),
                error_text: String::new(),
                created_at_ms: now_ms(),
            })
            .unwrap();
        id
    };

    let _root_ex = seed("alpha.local", "/", "", 200);
    let api_ex = seed("alpha.local", "/api/v1/users", "page=1", 200);
    let _api_item = seed("alpha.local", "/api/v1/users/99", "", 200);
    let _other = seed("beta.local", "/apiv2/ping", "", 200);

    node.runtime
        .store
        .insert_finding(&FindingRecord {
            id: new_id(),
            project_id: pid.clone(),
            exchange_id: Some(api_ex.clone()),
            rule_id: "passive.missing_csp".into(),
            title: "Missing CSP".into(),
            severity: "medium".into(),
            category: "headers".into(),
            confidence: "high".into(),
            description: "No CSP".into(),
            evidence: "missing".into(),
            remediation: "Add CSP".into(),
            status: "open".into(),
            actor_name: "scanner-passive".into(),
            actor_kind: ActorKind::Engine,
            task_id: None,
            created_at_ms: now_ms(),
        })
        .unwrap();

    // Add include scope rule for alpha.local via Control API
    let (sc_code, _) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/scope"),
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"rule_type":"include","host_pattern":"alpha.local","enabled":true}"#),
    )
    .await;
    assert_eq!(sc_code, 200);

    // Full sitemap shows both hosts, with alpha.local in scope and findings rolled up
    let (code, body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/sitemap"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(code, 200);
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(tree["total_hosts"], 2);
    assert_eq!(tree["total_exchanges"], 4);
    assert_eq!(tree["total_findings"], 1);
    assert_eq!(tree["roots"][0]["host"], "alpha.local");
    assert_eq!(tree["roots"][0]["in_scope"], true);
    assert_eq!(tree["roots"][0]["subtree_finding_count"], 1);
    assert_eq!(tree["roots"][0]["subtree_max_severity"], "medium");

    // in_scope_only=true filters out beta.local
    let (code_s, body_s) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/sitemap?in_scope_only=true"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(code_s, 200);
    let scoped: serde_json::Value = serde_json::from_str(&body_s).unwrap();
    assert_eq!(scoped["total_hosts"], 1);
    assert_eq!(scoped["roots"][0]["host"], "alpha.local");

    // Exact origin + path_prefix query on /exchanges matches only /api/v1/* on alpha.local
    let (code_e, body_e) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/exchanges?scheme=https&host_exact=alpha.local&port=443&path_prefix=/api"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(code_e, 200);
    let exs: serde_json::Value = serde_json::from_str(&body_e).unwrap();
    assert_eq!(exs.as_array().unwrap().len(), 2);

    // Content-addressed endpoint_graph artifact export
    let (code_a, body_a) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/sitemap/artifact?in_scope_only=true"),
        Some(token),
        Some("fabian"),
        None,
        None,
    )
    .await;
    assert_eq!(code_a, 200);
    let art: serde_json::Value = serde_json::from_str(&body_a).unwrap();
    assert_eq!(art["artifact_type"], "endpoint_graph");
    assert!(art["content_hash"].as_str().unwrap().starts_with("sha256:"));

    node.shutdown();
}
