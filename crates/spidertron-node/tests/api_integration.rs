use spidertron_core::http::{decoded_body_view, find_header_end, parse_raw_response};
use spidertron_node::{NodeConfig, RunningNode};
use spidertron_proxy::wire::read_raw_http_response;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

async fn chain_rpc_fixture(expected: Vec<(&'static str, serde_json::Value)>) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { for (method, response) in expected {
        let (mut stream, _) = listener.accept().await.unwrap(); let mut wire = Vec::new();
        loop { let mut buf = [0u8; 2048]; let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await.unwrap(); assert!(n > 0); wire.extend_from_slice(&buf[..n]);
            let Some((_, head, _)) = find_header_end(&wire) else { continue }; let header = String::from_utf8_lossy(&wire[..head]);
            let length = header.lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap())).unwrap(); if wire.len() >= head + length { break; } }
        let request: serde_json::Value = serde_json::from_slice(&wire[find_header_end(&wire).unwrap().1..]).unwrap(); assert_eq!(request["method"], method);
        let body = serde_json::to_vec(&response).unwrap(); stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap(); stream.write_all(&body).await.unwrap();
    }}); (addr, task)
}

#[tokio::test]
async fn chain_control_api_is_project_scoped_role_gated_pinned_and_audited() {
    use spidertron_core::auth::ApiTokenRole;
    let node = RunningNode::start(NodeConfig { api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(), db_path: None, database_url: None, auth_token: Some("chain-admin-token".into()), upstream_proxy: None, default_project_name: "chain-a".into(), no_auto_update: true, discovery: None }).await.unwrap();
    let project_a = node.runtime.store.list_projects().unwrap()[0].id.clone(); let project_b = node.runtime.store.create_project("chain-b", "isolation", "fabian").unwrap().id;
    for task_id in ["task-chain", "task-send"] { let now = spidertron_core::attribution::now_ms(); node.runtime.store.create_task(&spidertron_store::TaskRecord { id: task_id.into(), project_id: project_a.clone(), title: task_id.into(), description: String::new(), status: "open".into(), assignee: String::new(), external_ref: String::new(), created_by: "fabian".into(), created_at_ms: now, updated_at_ms: now }).unwrap(); }
    let (_, read_token) = node.runtime.create_api_token("reader".into(), "reader".into(), ApiTokenRole::ReadOnly, vec![project_a.clone()], None).unwrap();
    let (_, send_token) = node.runtime.create_api_token("sender".into(), "sender".into(), ApiTokenRole::RequestGen, vec![project_a.clone()], None).unwrap();
    let rpc_body = |addr: std::net::SocketAddr, operation: serde_json::Value| { let url = format!("http://{addr}/rpc"); let mut body = serde_json::json!({"rpc_url":url,"chain_id":31337}); body.as_object_mut().unwrap().extend(operation.as_object().unwrap().clone()); body.to_string() };
    let id = serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x7a69"});
    let (read_rpc, read_task) = chain_rpc_fixture(vec![("eth_chainId", id.clone()), ("eth_getBalance", serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x2a"})), ("eth_getTransactionCount", serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x3"})), ("eth_getCode", serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x6000"}))]).await;
    std::env::set_var("SPIDERTRON_CHAIN_RPC_URLS", format!("http://{read_rpc}/rpc"));
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{project_a}/chain/read"), Some(&read_token), Some("spoofed"), Some("task-chain"), Some(&rpc_body(read_rpc, serde_json::json!({"operation":"state","address":"0x0000000000000000000000000000000000000000"})))).await; assert_eq!(code, 200, "{body}"); read_task.await.unwrap();
    let (cross, _) = http_call(node.api_addr, "POST", &format!("/api/projects/{project_b}/chain/read"), Some(&read_token), None, None, Some(&rpc_body(read_rpc, serde_json::json!({"operation":"state","address":"0x0000000000000000000000000000000000000000"})))).await; assert_eq!(cross, 403);
    // Repeating the same URL in the request cannot approve an operator-unlisted endpoint.
    let (unapproved, unapproved_body) = http_call(node.api_addr, "POST", &format!("/api/projects/{project_a}/chain/read"), Some(&read_token), None, None, Some(&serde_json::json!({"rpc_url":"http://127.0.0.1:1/rpc","approved_rpc_url":"http://127.0.0.1:1/rpc","chain_id":31337,"operation":"call","to":"0x0000000000000000000000000000000000000000","data":"0x"}).to_string())).await; assert_eq!(unapproved, 403, "{unapproved_body}");
    let (denied, _) = http_call(node.api_addr, "POST", &format!("/api/projects/{project_a}/chain/send"), Some(&read_token), None, None, Some(&serde_json::json!({"rpc_url":"http://127.0.0.1:1","approved_rpc_url":"http://127.0.0.1:1","chain_id":31337,"signed_tx":"0xc001","disposable_wallet":true}).to_string())).await; assert_eq!(denied, 403);
    let (wrong_rpc, wrong_task) = chain_rpc_fixture(vec![("eth_chainId", serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x539"}))]).await;
    std::env::set_var("SPIDERTRON_CHAIN_RPC_URLS", format!("http://{wrong_rpc}/rpc"));
    let (wrong, wrong_body) = http_call(node.api_addr, "POST", &format!("/api/projects/{project_a}/chain/read"), Some(&read_token), None, None, Some(&rpc_body(wrong_rpc, serde_json::json!({"operation":"call","to":"0x0000000000000000000000000000000000000000","data":"0x"})))).await; assert_eq!(wrong, 400, "{wrong_body}"); wrong_task.await.unwrap();
    let (send_rpc, send_task) = chain_rpc_fixture(vec![("eth_chainId", id.clone()), ("eth_chainId", id), ("eth_sendRawTransaction", serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x0000000000000000000000000000000000000000000000000000000000000042"}))]).await;
    let send_url = format!("http://{send_rpc}/rpc"); std::env::set_var("SPIDERTRON_CHAIN_RPC_URLS", &send_url); let (sent, sent_body) = http_call(node.api_addr, "POST", &format!("/api/projects/{project_a}/chain/send"), Some(&send_token), None, Some("task-send"), Some(&serde_json::json!({"rpc_url":send_url,"chain_id":31337,"signed_tx":"0xc001","disposable_wallet":true}).to_string())).await; assert_eq!(sent, 200, "{sent_body}"); send_task.await.unwrap();
    let actions = node.runtime.store.list_actions(&project_a, &spidertron_store::ActionFilter { limit: 100, ..Default::default() }).unwrap(); let read = actions.iter().find(|a| a.action_type == "chain.read").unwrap(); assert_eq!(read.actor_name, "reader"); assert_eq!(read.task_id.as_deref(), Some("task-chain")); let send = actions.iter().find(|a| a.action_type == "chain.send_raw").unwrap(); assert_eq!(send.actor_name, "sender"); assert_eq!(send.task_id.as_deref(), Some("task-send")); assert!(!serde_json::to_string(&actions).unwrap().contains("signed_tx")); node.shutdown(); std::env::remove_var("SPIDERTRON_CHAIN_RPC_URLS");
}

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
        no_auto_update: true, discovery: None,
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
    check_saved_site_map(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_postgres_node_serves_saved_site_map_when_configured() {
    if let Ok(url) = std::env::var("SPIDERTRON_TEST_PG_URL") {
        check_saved_site_map(Some(url)).await;
    }
}

#[test]
fn live_postgres_node_reopens_migrated_crawl_reports_when_configured() {
    if std::env::var_os("SPIDERTRON_TEST_PG_URL").is_some() {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tools/test-crawl-report-migration.py");
        let outcome = std::process::Command::new("python3")
            .arg(script)
            .arg(env!("CARGO_BIN_EXE_spidertrond"))
            .status()
            .expect("start the loopback crawl migration fixture");
        assert!(outcome.success());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn history_search_reaches_oldest_saved_response() {
    check_deep_history(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_postgres_node_searches_deep_history_when_configured() {
    if let Ok(url) = std::env::var("SPIDERTRON_TEST_PG_URL") {
        check_deep_history(Some(url)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_checkpoints_selected_audit_progress() {
    check_job_progress_checkpoints(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_postgres_node_checkpoints_job_progress_when_configured() {
    if let Ok(url) = std::env::var("SPIDERTRON_TEST_PG_URL") {
        check_job_progress_checkpoints(Some(url)).await;
    }
}

/// A node audit of recorded responses saves and broadcasts checkpoints instead of every
/// update, and its saved report ends equal to the job the API returns.
async fn check_job_progress_checkpoints(database_url: Option<String>) {
    use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, ActorKind, TrafficSource};
    use spidertron_proxy::quickscan::PROGRESS_CHECKPOINT_INTERVAL;
    use spidertron_store::NewExchange;
    const ITEMS: usize = 300;
    let token = "progress-fixture";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url, auth_token: Some(token.into()), upstream_proxy: None,
        default_project_name: "progress-fixture".into(), no_auto_update: true, discovery: None,
    }).await.unwrap();
    let store = &node.runtime.store;
    let pid = store.create_project(&format!("progress-fixture-{}", new_id()), "", "fixture").unwrap().id;
    let body = "<!doctype html><title>item</title><p>recorded</p>";
    let mut exchange = NewExchange {
        id: new_id(), project_id: pid.clone(), scheme: "http".into(), host: "recorded.test".into(),
        port: 80, method: "GET".into(), path: String::new(), query: String::new(), http_version: "HTTP/1.1".into(),
        status_code: Some(200), content_type: "text/html".into(), duration_ms: 1, req_raw: Vec::new(),
        resp_raw: format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes(),
        req_original_raw: Vec::new(), resp_original_raw: Vec::new(), interim_responses_raw: Vec::new(),
        req_headers: Vec::new(),
        resp_headers: vec![spidertron_core::http::RawHeader { name: "Content-Type".into(), value: "text/html".into() }],
        source: TrafficSource::Proxy, attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
        parent_exchange_id: None, in_scope: true, intercepted: false, modified: false, is_websocket: false,
        tags: Vec::new(), notes: String::new(), error_text: String::new(), attempt_state: "completed".into(),
        failure_stage: String::new(), transforms: Vec::new(), truncated: false, created_at_ms: now_ms(),
    };
    for item in 0..ITEMS {
        exchange.id = new_id();
        exchange.path = format!("/items/{item}");
        exchange.req_raw = format!("GET /items/{item} HTTP/1.1\r\nHost: recorded.test\r\n\r\n").into_bytes();
        store.insert_exchange(&exchange).unwrap();
    }
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/scope"), Some(token), None, None,
        Some(r#"{"rule_type":"include","host_pattern":"recorded.test","enabled":true}"#)).await;
    assert_eq!(code, 200, "{body}");
    let (code, tree) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"), Some(token), None, None, None).await;
    assert_eq!(code, 200, "{tree}");
    let tree: serde_json::Value = serde_json::from_str(&tree).unwrap();
    let request = serde_json::json!({"node_id": tree["roots"][0]["id"], "audit_level": "passive", "max_audit_items": ITEMS});

    let started = std::time::Instant::now();
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/sitemap/audit"),
        Some(token), None, None, Some(&request.to_string())).await;
    assert_eq!(code, 200, "{body}");
    let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = job["id"].as_str().unwrap().to_string();
    for _ in 0..12_000 {
        if job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        job = serde_json::from_str(&body).unwrap();
    }
    let elapsed = started.elapsed();
    assert_eq!(job["status"], "completed", "{job}");
    assert_eq!((&job["audit_items_done"], &job["passive_responses_submitted"]), (&serde_json::json!(ITEMS), &serde_json::json!(ITEMS)));
    let saved: serde_json::Value = serde_json::from_str(&store.crawl_report(&pid, &id).unwrap().unwrap()).unwrap();
    assert_eq!(saved, job);

    // The job mutates its record at least once per item. The node publishes the initial
    // record, the first update, one snapshot per elapsed interval and the terminal state.
    let stats = node.runtime.quickscan.progress_stats();
    let intervals = (elapsed.as_millis() / PROGRESS_CHECKPOINT_INTERVAL.as_millis()) as u64;
    println!("{stats:?} in {elapsed:?}");
    assert!(stats.updates >= ITEMS as u64, "{stats:?}");
    assert!(stats.report_saves <= intervals + 3, "{stats:?} in {elapsed:?}");
    assert!(stats.events <= intervals + 2, "{stats:?} in {elapsed:?}");
    node.shutdown();
}

async fn check_deep_history(database_url: Option<String>) {
    use spidertron_core::attribution::{new_id, ActorAttribution, ActorKind, TrafficSource};
    use spidertron_store::NewExchange;
    let token = "history-fixture";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url, auth_token: Some(token.into()), upstream_proxy: None,
        default_project_name: "history-fixture".into(), no_auto_update: true, discovery: None,
    }).await.unwrap();
    let store = &node.runtime.store;
    let project = store.create_project(&new_id(), "", "fixture").unwrap();
    let other = store.create_project(&new_id(), "", "fixture").unwrap();
    let mut captured = NewExchange {
        id: new_id(), project_id: other.id.clone(), scheme: "http".into(), host: "local.test".into(),
        port: 80, method: "GET".into(), path: "/first".into(), query: String::new(), http_version: "HTTP/1.1".into(),
        status_code: Some(418), content_type: "text/plain".into(), duration_ms: 9,
        req_raw: b"GET /first HTTP/1.1\r\nHost: local.test\r\n\r\n".to_vec(),
        resp_raw: b"HTTP/1.1 418 Teapot\r\nX-Fixture: oldest\r\n\r\nOnly-Here".to_vec(),
        req_original_raw: vec![], resp_original_raw: vec![], interim_responses_raw: vec![], req_headers: vec![],
        resp_headers: vec![spidertron_core::http::RawHeader { name: "X-Fixture".into(), value: "oldest".into() }],
        source: TrafficSource::Proxy, attribution: ActorAttribution::new("fixture", ActorKind::Agent, None),
        parent_exchange_id: None, in_scope: true, intercepted: false, modified: false, is_websocket: false,
        tags: vec![], notes: String::new(), error_text: String::new(), attempt_state: "completed".into(),
        failure_stage: String::new(), transforms: vec![], truncated: false, created_at_ms: 1,
    };
    store.insert_exchange(&captured).unwrap();
    captured.id = new_id();
    captured.project_id = project.id.clone();
    store.insert_exchange(&captured).unwrap();
    captured.status_code = Some(200);
    captured.duration_ms = 1;
    captured.host = "other.test".into();
    captured.path = "/second".into();
    captured.req_raw = b"GET /second HTTP/1.1\r\nHost: other.test\r\n\r\n".to_vec();
    captured.resp_raw = b"HTTP/1.1 200 OK\r\n\r\nok".to_vec();
    captured.resp_headers.clear();
    for _ in 2..=5000 {
        captured.id = new_id();
        store.insert_exchange(&captured).unwrap();
    }
    captured.id = new_id();
    captured.status_code = None;
    captured.resp_raw.clear();
    captured.attempt_state = "failed".into();
    store.insert_exchange(&captured).unwrap();

    async fn sequences(node: &RunningNode, pid: &str, query: &str) -> Vec<i64> {
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges?{query}"),
            Some("history-fixture"), None, None, None).await;
        assert_eq!(code, 200, "{query}: {body}");
        serde_json::from_str::<Vec<spidertron_store::ExchangeSummary>>(&body).unwrap()
            .into_iter().map(|row| row.sequence_num).collect()
    }

    for query in [
        "httpql=resp.code.eq:418&limit=1",
        "httpql=resp.raw.cont:%22Only-Here%22&limit=1",
        "search=onLy-hEre&limit=1",
        "search=Only-.ere&is_regex=true&httpql=resp.header.cont:%22oldest%22&limit=1",
        "sort_by=seq&sort_dir=asc&limit=1",
        "sort_by=host&sort_dir=asc&limit=1",
        "sort_by=path&sort_dir=asc&limit=1",
        "sort_by=time&sort_dir=desc&limit=1",
        "sort_by=len&sort_dir=desc&limit=1",
        "sort_by=code&sort_dir=desc&limit=1",
        "status_min=418&status_max=418&limit=1",
    ] {
        assert_eq!(sequences(&node, &project.id, query).await, [1], "{query}");
    }
    assert_eq!(sequences(&node, &project.id, "sort_by=code&sort_dir=asc&limit=2").await, [5001,5000]);
    for field in ["seq","code","host","path","len","time"] {
        let page = format!("sort_by={field}&sort_dir=asc&status_min=200&status_max=200&offset=300&limit=2");
        let expected = if field == "seq" { [302,303] } else { [4700,4699] };
        assert_eq!(sequences(&node, &project.id, &page).await, expected, "{field}");
    }
    assert!(sequences(&node, &project.id, "httpql=resp.code.eq:404").await.is_empty());
    assert!(sequences(&node, &project.id, "status_min=500&httpql=resp.code.eq:418").await.is_empty());
    assert_eq!(sequences(&node, &project.id, "httpql=resp.code.eq:418%20OR%20resp.code.eq:200&limit=1").await, [5000]);
    assert_eq!(sequences(&node, &project.id, "httpql=resp.code.eq:200%20AND%20req.path.eq:%22/second%22&offset=300&limit=2").await, [4700,4699]);
    assert_eq!(sequences(&node, &project.id, "httpql=NOT%20resp.code.eq:418&limit=1").await, [5001]);
    assert!(sequences(&node, &other.id, "httpql=resp.code.eq:200").await.is_empty());
    assert!(sequences(&node, &project.id, "sort_by=code&limit=0").await.is_empty());
    assert_eq!(sequences(&node, &project.id, "sort_by=seq&offset=5000&limit=1").await, [1]);
    let capped = sequences(&node, &project.id, "sort_by=seq&sort_dir=asc&limit=6000").await;
    assert_eq!((capped.len(), capped.first(), capped.last()), (5000, Some(&1), Some(&5000)));

    // A new high status would sort onto a later page if the query admitted live inserts.
    let mut scan = spidertron_store::HistorySearch::new(Default::default(),
        spidertron_store::HistoryOrder::new("status", true), 6000).unwrap();
    assert!(!scan.read_page(store.as_ref(), &project.id, false, |_, _| true).unwrap());
    captured.id = new_id();
    captured.status_code = Some(503);
    store.insert_exchange(&captured).unwrap();
    while !scan.read_page(store.as_ref(), &project.id, false, |_, _| true).unwrap() {}
    assert_eq!(scan.rows.len(), 5001);
    assert_eq!(scan.rows.last().unwrap().status_code, Some(418));
    node.shutdown();
}

async fn check_saved_site_map(database_url: Option<String>) {
    use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, ActorKind, TrafficSource};
    use spidertron_store::{FindingRecord, NewExchange};

    let token = "sitemap-token";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "sitemap-proj".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();

    let pid = node.runtime.store
        .create_project(&format!("sitemap-fixture-{}", new_id()), "", "fixture")
        .unwrap().id;

    let (unauthenticated, _) = http_call(node.api_addr, "GET", "/api/scanner/checks", None, None, None, None).await;
    assert_eq!(unauthenticated, 401);
    let (code, body) = http_call(node.api_addr, "GET", "/api/scanner/checks", Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let catalog: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(catalog["version"], spidertron_proxy::ACTIVE_CHECK_REGISTRY_VERSION);
    assert_eq!(catalog["checks"].as_array().unwrap().len(), 17);
    assert!(catalog["checks"].as_array().unwrap().iter().any(|check| check["id"] == "active.boolean_sqli_string"));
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
                req_original_raw: Vec::new(),
                resp_original_raw: Vec::new(),
                interim_responses_raw: Vec::new(),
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
                attempt_state: "completed".into(),
                failure_stage: String::new(),
                transforms: Vec::new(),
                truncated: false,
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

#[tokio::test]
async fn quickscan_reports_null_byte_extension_filter_bypass_only_on_vulnerable_file_server() {
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_hits = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break; };
            let server_hits = Arc::clone(&server_hits);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 { return; }
                let path = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap()
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                server_hits.lock().unwrap().push(path.clone());
                let refusal = "<h1>Error: Only .md and .pdf files are allowed!</h1>";
                let (status, kind, body) = match path.as_str() {
                    "/" => ("200 OK", "text/html", "<html><a href='/files/notes.md'>n</a><a href='/files/backup.bak'>b</a>\
                        <a href='/safe/notes.md'>n</a><a href='/safe/backup.bak'>b</a>\
                        <a href='/all/notes.md'>n</a><a href='/all/backup.bak'>b</a>\
                        <a href='/quiet/notes.md'>n</a><a href='/quiet/backup.bak'>b</a></html>"),
                    "/files/notes.md" | "/safe/notes.md" | "/all/notes.md" | "/quiet/notes.md" => ("200 OK", "text/markdown", "# notes"),
                    "/files/backup.bak" | "/safe/backup.bak" | "/all/backup.bak" => ("403 Forbidden", "text/html", refusal),
                    // This directory refuses without naming a type; the served sibling supplies one.
                    "/quiet/backup.bak" => ("403 Forbidden", "text/plain", "Forbidden"),
                    // Vulnerable: the name is checked whole, the file is opened up to the decoded null byte.
                    "/files/backup.bak%2500.md" | "/quiet/backup.bak%2500.md" => ("200 OK", "application/octet-stream", "synthetic-backup-canary"),
                    // A catch-all serves the same page for any name with a permitted extension.
                    p if p.starts_with("/all/") && p.ends_with(".md") => ("200 OK", "text/markdown", "# generic page"),
                    p if p.contains("%00") => ("400 Bad Request", "text/plain", "bad request"),
                    p if p.starts_with("/safe/") && p.contains('%') => ("403 Forbidden", "text/html", refusal),
                    _ => ("404 Not Found", "text/plain", "missing"),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "extension-filter-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "extension-filter".into(), no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    for (level, expect_probes) in [("passive", false), ("basic_active", true)] {
        hits.lock().unwrap().clear();
        let body = serde_json::json!({
            "target": format!("http://127.0.0.1:{port}/"), "engine": "static",
            "mode": "crawl_and_audit", "audit_level": level, "max_pages": 60, "max_depth": 2, "concurrency": 2,
        }).to_string();
        let (code, started) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
            Some(token), None, None, Some(&body)).await;
        assert_eq!(code, 200, "{started}");
        let mut job: serde_json::Value = serde_json::from_str(&started).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..800 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, response) = http_call(node.api_addr, "GET",
                &format!("/api/projects/{pid}/quickscan/{id}"), Some(token), None, None, None).await;
            assert_eq!(code, 200);
            job = serde_json::from_str(&response).unwrap();
        }
        assert_eq!(job["status"], "completed", "{job}");
        let seen = hits.lock().unwrap().clone();
        let probes: Vec<&String> = seen.iter().filter(|p| p.contains('%')).collect();
        if !expect_probes {
            assert!(probes.is_empty(), "{probes:?}");
            continue;
        }
        // Vulnerable directory: %00 refused, %2500 served, then one missing-name control.
        let in_dir = |dir: &str| probes.iter().filter(|p| p.starts_with(dir)).map(|p| p.as_str()).collect::<Vec<_>>();
        let files = in_dir("/files/");
        assert_eq!(files.len(), 3, "{files:?}");
        assert_eq!(&files[..2], ["/files/backup.bak%00.md", "/files/backup.bak%2500.md"]);
        assert!(files[2].starts_with("/files/spdr-") && files[2].ends_with(".bak%2500.md"), "{files:?}");
        // Fixed directory: both encodings for both named extensions, no control.
        assert_eq!(in_dir("/safe/"), ["/safe/backup.bak%00.md", "/safe/backup.bak%2500.md",
            "/safe/backup.bak%00.pdf", "/safe/backup.bak%2500.pdf"]);
        // Catch-all directory: the first hit is retracted by its control.
        let all = in_dir("/all/");
        assert_eq!(all.len(), 2, "{all:?}");
        assert!(all[1].starts_with("/all/spdr-"), "{all:?}");
        // The silent refusal takes its extension from the served sibling.
        assert_eq!(in_dir("/quiet/").len(), 3, "{probes:?}");

        let (code, response) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/findings"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200);
        let findings: Vec<serde_json::Value> = serde_json::from_str(&response).unwrap();
        let bypass: Vec<&serde_json::Value> = findings.iter()
            .filter(|f| f["rule_id"] == "active.null_byte_extension_filter_bypass").collect();
        assert_eq!(bypass.len(), 2, "{findings:?}");
        for finding in &bypass {
            assert!(!finding.to_string().contains("synthetic-backup-canary"));
            let exchange_id = finding["exchange_id"].as_str().unwrap();
            let (code, response) = http_call(node.api_addr, "GET",
                &format!("/api/projects/{pid}/exchanges/{exchange_id}"), Some(token), None, None, None).await;
            assert_eq!(code, 200, "{response}");
            assert!(response.contains("backup.bak%2500.md"), "{response}");
        }
        let coverage = job["audit_check_coverage"].as_array()
            .cloned().unwrap_or_default();
        let rows: Vec<&serde_json::Value> = coverage.iter()
            .filter(|row| row["check_id"] == "active.null_byte_extension_filter_bypass").collect();
        assert_eq!(rows.len(), 4, "{job}");
    }
    // The direct single-request scan reaches the same check as the crawl audit.
    let (code, response) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges?limit=1000"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200);
    let listed: serde_json::Value = serde_json::from_str(&response).unwrap();
    let listed = listed.as_array().cloned()
        .unwrap_or_else(|| listed["exchanges"].as_array().cloned().unwrap_or_default());
    for (path, expected) in [("/files/backup.bak", vec!["/files/backup.bak%00.md", "/files/backup.bak%2500.md"]),
        ("/safe/backup.bak", vec!["/safe/backup.bak%00.md", "/safe/backup.bak%2500.md",
            "/safe/backup.bak%00.pdf", "/safe/backup.bak%2500.pdf"])] {
        let baseline = listed.iter().find(|row| row["path"] == path && row["status_code"] == 403)
            .unwrap_or_else(|| panic!("no refused {path} in {response}"));
        hits.lock().unwrap().clear();
        let body = serde_json::json!({ "exchange_id": baseline["id"] }).to_string();
        let (code, response) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/scan/active"),
            Some(token), None, None, Some(&body)).await;
        assert_eq!(code, 200, "{response}");
        let summary: serde_json::Value = serde_json::from_str(&response).unwrap();
        let rows = summary["check_coverage"].as_array().cloned().unwrap_or_default();
        assert_eq!(rows.len(), 1, "{summary}");
        assert_eq!(rows[0]["check_id"], "active.null_byte_extension_filter_bypass", "{summary}");
        let seen = hits.lock().unwrap().clone();
        assert_eq!(&seen[..expected.len()], &expected[..], "{seen:?}");
    }
    node.shutdown();
    server.abort();
}

#[tokio::test]
async fn static_quickscan_reaches_application_page_before_terminal_metadata() {
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_hits = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break; };
            let server_hits = Arc::clone(&server_hits);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 { return; }
                let path = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap()
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                server_hits.lock().unwrap().push(path.clone());
                let (status, body) = match path.as_str() {
                    "/" => ("200 OK", "<html><a href='/app'>Application</a></html>"),
                    "/app" => ("200 OK", "<html>application page</html>"),
                    _ => ("404 Not Found", "missing"),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "crawl-priority-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "crawl-priority".into(), no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    for (mode, expected_status) in [("crawl", "completed"), ("crawl_and_audit", "incomplete")] {
        hits.lock().unwrap().clear();
        let body = serde_json::json!({
            "target": format!("http://127.0.0.1:{port}/"),
            "mode": mode, "max_pages": 8, "max_depth": 1, "concurrency": 1,
        }).to_string();
        let (code, started) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
            Some(token), None, None, Some(&body)).await;
        assert_eq!(code, 200, "{started}");
        let mut job: serde_json::Value = serde_json::from_str(&started).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..120 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, response) = http_call(node.api_addr, "GET",
                &format!("/api/projects/{pid}/quickscan/{id}"), Some(token), None, None, None).await;
            assert_eq!(code, 200);
            job = serde_json::from_str(&response).unwrap();
        }
        assert_eq!(job["status"], expected_status, "{job}");
        assert_eq!(job["pages_crawled"], 8);
        assert_eq!(job["depth_reached"], 1);
        let hits = hits.lock().unwrap();
        assert!(hits.contains(&"/app".to_string()), "{hits:?}");
        assert!(hits.contains(&"/sitemap.xml".to_string()), "{hits:?}");
        assert!(!hits.contains(&"/.git/config".to_string()), "{hits:?}");
        assert!(!hits.contains(&"/.env".to_string()), "{hits:?}");
    }
    node.shutdown();
    server.abort();
}

#[tokio::test]
async fn quickscan_auto_scopes_crawls_populates_sitemap_and_detects_basic_issues() {
    use base64::Engine;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write as _;
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio::io::AsyncReadExt;

    // Spin up a local loopback target site with HTML links, robots.txt, sitemap.xml, JS routes, redirect, and seeded hygiene issues.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let db_path = std::env::temp_dir().join(format!("spidertron-scan-sqlite-{}.db", spidertron_core::attribution::new_id()));
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute_batch("CREATE TABLE sample (value TEXT); INSERT INTO sample VALUES ('synthetic-db-canary');").unwrap();
    drop(db);
    let sqlite_body = Arc::new(std::fs::read(&db_path).unwrap());
    std::fs::remove_file(&db_path).unwrap();
    let server_handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = target_listener.accept().await else {
                break;
            };
            let sqlite_body = Arc::clone(&sqlite_body);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                if path == "/sitemap.xml.gz"
                    || path == "/sitemap-extra.xml.gz"
                    || path == "/sitemap-http-encoded.xml.gz"
                    || path == "/large.xml.gz"
                {
                    let xml = if path == "/large.xml.gz" {
                        format!(
                            "<urlset><url><loc>/must-not-crawl</loc></url>{}</urlset>",
                            " ".repeat(600 * 1024)
                        )
                    } else if path == "/sitemap-http-encoded.xml.gz" {
                        "<urlset><url><loc>/http-encoded/</loc></url></urlset>".to_string()
                    } else if path == "/sitemap.xml.gz" {
                        "<urlset><url><loc>/gzip-root-only</loc></url></urlset>".to_string()
                    } else {
                        "<urlset><url><loc>/files/</loc></url><url><loc>/excluded/secret</loc></url><url><loc>http://outofscope.invalid/escape</loc></url></urlset>".to_string()
                    };
                    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
                    gzip.write_all(xml.as_bytes()).unwrap();
                    let compressed = gzip.finish().unwrap();
                    let encoding = if path == "/sitemap-http-encoded.xml.gz" {
                        "Content-Encoding: gzip\r\n"
                    } else {
                        ""
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\n{encoding}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        compressed.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&compressed).await;
                    return;
                }

                if path == "/.git/index" || path == "/not-git/index" {
                    let index = base64::engine::general_purpose::STANDARD.decode(
                        "RElSQwAAAAIAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACBpAAAAAAAAAAAAAAAAAEBAQEBAQEBAQEBAQEBAQEBAQEBAAFhAONZmTQpKRZCB6gE21iPPHGbNT2b"
                    ).unwrap();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        index.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&index).await;
                    return;
                }

                if path == "/downloads/sample.db" || path == "/downloads/fake.db" {
                    let mut body = sqlite_body.as_ref().clone();
                    if path == "/downloads/fake.db" { body[21] = 63; }
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                    return;
                }

                let (status, ct, extra_hdrs, body) = match path {
                    "/" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        "Server: TestHTTP/2.4\r\nRefresh: 0; url=/header-landed\r\n",
                        r#"<!doctype html><html><head><meta content="0; URL=/meta-landed" http-equiv="refresh"><meta http-equiv="refresh" content="0;url=http://outofscope.invalid/meta-escape"></head><body>
                            <a href="/about">About</a>
                            <a href="/base-page">Base page</a>
                            <a href="/not-git/config">Unrelated config</a>
                            <a href="/not-git/HEAD">Unrelated HEAD</a>
                            <a href="/not-git/index">Unrelated index</a>
                            <a href="/downloads/sample.db">SQLite sample</a>
                            <a href="/downloads/fake.db">Invalid SQLite sample</a>
                            <a href="/not-env">Unrelated environment text</a>
                            <a href="/not-htpasswd">Unrelated password-file text</a>
                            <a href="/not-actuator/env">Unrelated Actuator-shaped JSON</a>
                            <a href="/not-sitemap.xml">HTML sitemap fallback</a>
                            <a href="/commented-sitemap.xml">Sitemap with commented locations</a>
                            <a href="/not-status?auto">Unrelated status text</a>
                            <a href="/not-metrics">Unrelated metrics text</a>
                            <a href="/login">Login</a>
                            <a href="/redirect">Redirect</a>
                            <a href="/excluded/secret">Excluded</a>
                            <a href="http://outofscope.invalid/escape">External</a>
                            <script src="/static/app.js"></script>
                            <script src="/static/header.js"></script>
                            <script src="/static/inline.js"></script>
                            <script src="/static/inline-header.js"></script>
                            <script src="/static/percent.js"></script>
                        </body></html>"#,
                    ),
                    "/about" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        "Server: TestHTTP/2.4\r\nRefresh: 0;url=/duplicate-header\r\nRefresh: 0;url=/duplicate-header\r\n",
                        "<html><body><h1>About</h1></body></html>",
                    ),
                    "/base-page" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        "",
                        "<html><head><base href=\"/base-area/\"></head><body><a href=\"only-via-base\">Nested</a></body></html>",
                    ),
                    "/base-area/only-via-base" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        "",
                        "<html><body>Discovered through base URL</body></html>",
                    ),
                    "/login" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        "Server: TestHTTP/2.4\r\nSet-Cookie: sid=demo123; Path=/\r\n",
                        r#"<html><body><form action="/login" method="POST"><input type="password" name="pw"></form></body></html>"#,
                    ),
                    "/redirect" => (
                        "302 Found",
                        "text/plain",
                        "Location: /landed\r\n",
                        "moving",
                    ),
                    "/landed" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        "",
                        "<html><body>Landed</body></html>",
                    ),
                    "/meta-landed" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        "",
                        "<html><body>Meta refresh landing</body></html>",
                    ),
                    "/header-landed" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        "",
                        "<html><body>Header refresh landing</body></html>",
                    ),
                    "/static/app.js" => (
                        "200 OK",
                        "application/javascript",
                        "",
                        "const endpoint = \"/api/v1/health\";\n//# sourceMappingURL=app.js.map\n",
                    ),
                    "/static/app.js.map" => (
                        "200 OK", "application/json", "",
                        r#"{"version":3,"mappings":"","sources":["src/app.ts"],"sourcesContent":["fetch('/api/from-map')"]}"#,
                    ),
                    "/static/header.js" => (
                        "200 OK", "application/javascript", "sourcemap: header.js.map\r\n",
                        "console.log('header');\n//# sourceMappingURL=ignored.map\n",
                    ),
                    "/static/header.js.map" => (
                        "200 OK", "application/json", "",
                        r#"{"version":3,"mappings":"","sources":["src/header.ts"],"sourcesContent":["fetch('/api/from-header-map')"]}"#,
                    ),
                    "/static/inline.js" => (
                        "200 OK", "application/javascript", "",
                        "console.log('inline');\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,eyJ2ZXJzaW9uIjozLCJtYXBwaW5ncyI6IiIsInNvdXJjZXMiOlsic3JjL2lubGluZS50cyJdLCJzb3VyY2VzQ29udGVudCI6WyJmZXRjaCgnL2FwaS9mcm9tLWlubGluZS1tYXAnKSJdfQ==\n",
                    ),
                    "/static/inline-header.js" => (
                        "200 OK", "application/javascript",
                        "sourcemap: data:application/json;base64,eyJ2ZXJzaW9uIjozLCJtYXBwaW5ncyI6IiIsInNvdXJjZXMiOlsic3JjL2lubGluZS50cyJdLCJzb3VyY2VzQ29udGVudCI6WyJmZXRjaCgnL2FwaS9mcm9tLWlubGluZS1oZWFkZXItbWFwJykiXX0=\r\n",
                        "console.log('inline header');\n//# sourceMappingURL=ignored-inline.map\n",
                    ),
                    "/static/percent.js" => (
                        "200 OK", "application/javascript", "",
                        "console.log('percent');\n//# sourceMappingURL=data:application/json,%7B%22version%22%3A3%2C%22mappings%22%3A%22%22%2C%22sources%22%3A%5B%22src%2Fpercent.ts%22%5D%2C%22sourcesContent%22%3A%5B%22fetch%28%27%2Fapi%2Ffrom-percent-map%27%29%22%5D%7D\n",
                    ),
                    "/api/v1/health" => (
                        "200 OK",
                        "application/json",
                        "",
                        r#"{"ok":true}"#,
                    ),
                    "/api/from-map" => (
                        "200 OK", "application/json", "", r#"{"map":true}"#,
                    ),
                    "/api/from-header-map" => (
                        "200 OK", "application/json", "", r#"{"headerMap":true}"#,
                    ),
                    "/api/from-inline-map" | "/api/from-inline-header-map" => (
                        "200 OK", "application/json", "", r#"{"inlineMap":true}"#,
                    ),
                    "/api/from-percent-map" => (
                        "200 OK", "application/json", "", r#"{"percentMap":true}"#,
                    ),
                    "/.git/config" | "/not-git/config" => (
                        "200 OK",
                        "text/plain",
                        "",
                        "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://private.invalid/synthetic-canary\n",
                    ),
                    "/.git/HEAD" | "/not-git/HEAD" => (
                        "200 OK",
                        "text/plain",
                        "",
                        "ref: refs/heads/synthetic-private-branch\n",
                    ),
                    "/.env" | "/not-env" => (
                        "200 OK",
                        "text/plain",
                        "",
                        "APP_ENV=production\nSECRET_KEY=synthetic-env-canary\n",
                    ),
                    "/web.config" => (
                        "200 OK",
                        "application/xml",
                        "",
                        "<?xml version=\"1.0\"?><configuration><connectionStrings><add name=\"db\" connectionString=\"synthetic-web-config-canary\" /></connectionStrings></configuration>",
                    ),
                    "/appsettings.json" => (
                        "200 OK",
                        "application/json",
                        "",
                        r#"{"ConnectionStrings":{"Main":"Server=synthetic;User ID=synthetic;Password=synthetic-appsettings-canary"}}"#,
                    ),
                    "/actuator/env" | "/not-actuator/env" => (
                        "200 OK",
                        "application/vnd.spring-boot.actuator.v3+json",
                        "",
                        r#"{"activeProfiles":[],"defaultProfiles":["default"],"propertySources":[{"name":"systemEnvironment","properties":{"SPRING_DATASOURCE_PASSWORD":{"value":"synthetic-actuator-canary"}}}]}"#,
                    ),
                    "/not-sitemap.xml" => (
                        "200 OK", "text/html", "",
                        "<html><body><loc>/phantom-from-html</loc></body></html>",
                    ),
                    "/commented-sitemap.xml" => (
                        "200 OK", "application/xml", "",
                        "<urlset><url><loc>/commented-real</loc></url><!-- <loc>/phantom-from-comment</loc> --><![CDATA[<loc>/phantom-from-cdata</loc>]]></urlset>",
                    ),
                    "/commented-real" => ("200 OK", "text/html", "", "<html>real sitemap page</html>"),
                    "/phpinfo.php" => (
                        "200 OK",
                        "text/html",
                        "",
                        r#"<!DOCTYPE html><html><head><title>phpinfo()</title></head><body><h1 class="p">PHP Version 8.3.12</h1><table><tr><td class="e">System</td><td class="v">synthetic-private-host</td></tr></table></body></html>"#,
                    ),
                    "/server-status?auto" | "/not-status?auto" => (
                        "200 OK",
                        "text/plain",
                        "",
                        "localhost\nServerVersion: Apache/2.4.59 (Unix) synthetic-private-host\nServerUptimeSeconds: 4321\nBusyWorkers: 1\nIdleWorkers: 3\nScoreboard: _W__\n",
                    ),
                    "/metrics" | "/not-metrics" => (
                        "200 OK",
                        "text/plain; version=0.0.4",
                        "",
                        "# TYPE synthetic_private_requests counter\nsynthetic_private_requests{route=\"/x\"} 4\n# TYPE process_up gauge\nprocess_up 1\n# TYPE latency histogram\nlatency_bucket{le=\"+Inf\"} 2\nlatency_sum 0.5\nlatency_count 2\n",
                    ),
                    "/robots.txt" => (
                        "200 OK",
                        "text/plain",
                        "",
                        "User-agent: *\nDisallow: /admin/debug\nSitemap: /sitemap.xml\n",
                    ),
                    "/sitemap.xml" => (
                        "200 OK",
                        "application/xml",
                        "",
                        "<?xml version=\"1.0\"?><sitemapindex><sitemap><loc>/sitemap-extra.xml.gz</loc></sitemap><sitemap><loc>/sitemap-http-encoded.xml.gz</loc></sitemap><sitemap><loc>/large.xml.gz</loc></sitemap></sitemapindex>",
                    ),
                    "/sitemap_index.xml" => (
                        "200 OK",
                        "application/xml",
                        "",
                        "<sitemapindex><sitemap><loc>/sitemap-index-child.xml</loc></sitemap></sitemapindex>",
                    ),
                    "/sitemap-index-child.xml" => (
                        "200 OK",
                        "application/xml",
                        "",
                        "<urlset><url><loc>/index-only</loc></url></urlset>",
                    ),
                    "/index-only" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        "",
                        "<html><body>Only in sitemap_index.xml</body></html>",
                    ),
                    "/gzip-root-only" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        "",
                        "<html><body>Only in sitemap.xml.gz</body></html>",
                    ),
                    "/files/" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        "",
                        "<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1><pre><a href=\"../\">../</a><a href=\"sample.txt\">sample.txt</a></pre></body></html>",
                    ),
                    "/files/sample.txt" => ("200 OK", "text/plain", "", "synthetic file"),
                    "/.htpasswd" | "/not-htpasswd" => (
                        "200 OK", "text/plain", "",
                        "synthetic-operator:$apr1$syntheti$ICuiDqc5bfwMGemToZFi5/\n",
                    ),
                    "/http-encoded/" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        "",
                        "<html><body>From content-encoded sitemap</body></html>",
                    ),
                    "/admin/debug" => (
                        "500 Internal Server Error",
                        "text/plain",
                        "",
                        "Traceback (most recent call last):\n  File \"app.py\", line 12\n",
                    ),
                    "/excluded/secret" => (
                        "200 OK",
                        "text/plain",
                        "",
                        "SHOULD NEVER BE CRAWLED",
                    ),
                    _ => ("404 Not Found", "text/plain", "", "not found"),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\n{extra_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let token = "quickscan-token";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "quickscan-proj".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();

    // Pre-add an Exclude rule for /excluded* to prove Quickscan honors active excludes
    let (ex_code, _) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/scope"),
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"rule_type":"exclude","host_pattern":"127.0.0.1","path_pattern":"/excluded*","enabled":true}"#),
    )
    .await;
    assert_eq!(ex_code, 200);

    // Trigger Quickscan with bare host:port (no prior Include rule)
    let (start_code, start_body) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/quickscan"),
        Some(token),
        Some("fabian"),
        None,
        Some(&format!(
            r#"{{"target":"127.0.0.1:{target_port}","max_pages":80,"max_depth":3,"concurrency":4}}"#
        )),
    )
    .await;
    assert_eq!(start_code, 200, "start_body={start_body}");
    let started: serde_json::Value = serde_json::from_str(&start_body).unwrap();
    assert_eq!(started["scope_added"], true);
    let jid = started["id"].as_str().unwrap().to_string();

    // Poll until completed
    let mut job = started;
    for _ in 0..100 {
        if job["status"] != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let (c, b) = http_call(
            node.api_addr,
            "GET",
            &format!("/api/projects/{pid}/quickscan/{jid}"),
            Some(token),
            None,
            None,
            None,
        )
        .await;
        assert_eq!(c, 200);
        job = serde_json::from_str(&b).unwrap();
    }
    assert_eq!(job["status"], "completed", "job={job}");
    assert!(job["pages_crawled"].as_u64().unwrap() >= 10, "job={job}");
    assert!(job["findings_count"].as_u64().unwrap() >= 5, "job={job}");
    let map_findings: Vec<_> = node.runtime.store.list_findings(&pid).unwrap().into_iter()
        .filter(|finding| finding.rule_id == "passive.embedded_source_map").collect();
    assert_eq!(map_findings.len(), 2, "{map_findings:?}");
    let map_paths: Vec<_> = map_findings.iter().map(|finding| {
        assert!(!finding.evidence.contains("src/"));
        assert!(!finding.evidence.contains("fetch("));
        node.runtime.store.get_exchange(&pid, finding.exchange_id.as_deref().unwrap())
            .unwrap().unwrap().summary.path
    }).collect();
    assert!(map_paths.contains(&"/static/app.js.map".to_string()));
    assert!(map_paths.contains(&"/static/header.js.map".to_string()));
    assert!(job["passive_responses_submitted"].as_u64().unwrap() >= 10, "job={job}");
    let passive_coverage = job["passive_check_coverage"].as_array().unwrap();
    assert_eq!(passive_coverage.len(), 2, "job={job}");
    for id in ["passive.security_headers", "passive.secrets_and_disclosures"] {
        let row = passive_coverage.iter().find(|row| row["check_id"] == id).unwrap();
        assert_eq!(row["responses_inspected"], job["passive_responses_submitted"], "job={job}");
    }

    // Verify scope rule was persisted for 127.0.0.1
    let (sc_code, sc_body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/scope"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(sc_code, 200);
    let scope_rules: serde_json::Value = serde_json::from_str(&sc_body).unwrap();
    assert!(scope_rules
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["rule_type"] == "include" && r["host_pattern"] == "127.0.0.1"));

    // Verify crawled exchanges were logged with source=crawler and actor=fabian, and NEVER hit /excluded/secret or outofscope.invalid
    let (h_code, h_body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/exchanges?source=crawler&limit=100"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(h_code, 200);
    let crawled: Vec<serde_json::Value> = serde_json::from_str(&h_body).unwrap();
    let paths: Vec<&str> = crawled
        .iter()
        .filter_map(|e| e["path"].as_str())
        .collect();
    assert!(paths.contains(&"/"), "paths={paths:?}");
    assert!(paths.contains(&"/about"), "paths={paths:?}");
    assert!(paths.contains(&"/files/sample.txt"), "directory index link was not crawled: {paths:?}");
    assert!(paths.contains(&"/base-page"), "paths={paths:?}");
    assert!(paths.contains(&"/base-area/only-via-base"), "paths={paths:?}");
    assert!(!paths.contains(&"/only-via-base"), "relative link ignored the document base: {paths:?}");
    assert!(paths.contains(&"/login"), "paths={paths:?}");
    assert!(paths.contains(&"/landed"), "paths={paths:?}");
    assert!(paths.contains(&"/meta-landed"), "paths={paths:?}");
    assert!(paths.contains(&"/header-landed"), "paths={paths:?}");
    assert!(!paths.contains(&"/duplicate-header"), "duplicate Refresh header was followed: {paths:?}");
    assert!(paths.contains(&"/static/app.js"), "paths={paths:?}");
    assert!(paths.contains(&"/static/app.js.map"), "paths={paths:?}");
    assert!(paths.contains(&"/api/from-map"), "paths={paths:?}");
    assert!(paths.contains(&"/static/header.js.map"), "paths={paths:?}");
    assert!(paths.contains(&"/api/from-header-map"), "paths={paths:?}");
    assert!(paths.contains(&"/api/from-inline-map"), "paths={paths:?}");
    assert!(paths.contains(&"/api/from-inline-header-map"), "paths={paths:?}");
    assert!(paths.contains(&"/api/from-percent-map"), "paths={paths:?}");
    assert!(!paths.contains(&"/static/ignored.map"), "source map header did not override annotation: {paths:?}");
    assert!(!paths.contains(&"/static/ignored-inline.map"), "inline source map header did not override annotation: {paths:?}");
    assert!(paths.contains(&"/api/v1/health"), "paths={paths:?}");
    assert!(paths.contains(&"/.git/config"), "paths={paths:?}");
    assert!(paths.contains(&"/.git/HEAD"), "paths={paths:?}");
    assert!(paths.contains(&"/.git/index"), "paths={paths:?}");
    assert!(paths.contains(&"/.htpasswd"), "paths={paths:?}");
    assert!(paths.contains(&"/not-htpasswd"), "paths={paths:?}");
    assert!(paths.contains(&"/not-git/config"), "paths={paths:?}");
    assert!(paths.contains(&"/not-git/HEAD"), "paths={paths:?}");
    assert!(paths.contains(&"/not-git/index"), "paths={paths:?}");
    assert!(paths.contains(&"/downloads/sample.db"), "paths={paths:?}");
    assert!(paths.contains(&"/downloads/fake.db"), "paths={paths:?}");
    assert!(paths.contains(&"/.env"), "paths={paths:?}");
    assert!(paths.contains(&"/web.config"), "paths={paths:?}");
    assert!(paths.contains(&"/appsettings.json"), "paths={paths:?}");
    assert!(paths.contains(&"/actuator/env"), "paths={paths:?}");
    assert!(paths.contains(&"/not-actuator/env"), "paths={paths:?}");
    assert!(paths.contains(&"/not-sitemap.xml"), "paths={paths:?}");
    assert!(!paths.contains(&"/phantom-from-html"), "paths={paths:?}");
    assert!(paths.contains(&"/commented-sitemap.xml"), "paths={paths:?}");
    assert!(paths.contains(&"/commented-real"), "paths={paths:?}");
    assert!(!paths.contains(&"/phantom-from-comment"), "paths={paths:?}");
    assert!(!paths.contains(&"/phantom-from-cdata"), "paths={paths:?}");
    assert!(paths.contains(&"/phpinfo.php"), "paths={paths:?}");
    assert!(paths.contains(&"/server-status"), "paths={paths:?}");
    assert!(paths.contains(&"/not-status"), "paths={paths:?}");
    assert!(paths.contains(&"/metrics"), "paths={paths:?}");
    assert!(paths.contains(&"/not-metrics"), "paths={paths:?}");
    assert!(paths.contains(&"/not-env"), "paths={paths:?}");
    assert!(paths.contains(&"/robots.txt"), "paths={paths:?}");
    assert!(paths.contains(&"/sitemap.xml"), "paths={paths:?}");
    assert!(paths.contains(&"/sitemap_index.xml"), "paths={paths:?}");
    assert!(paths.contains(&"/sitemap-index-child.xml"), "paths={paths:?}");
    assert!(paths.contains(&"/index-only"), "paths={paths:?}");
    assert!(paths.contains(&"/sitemap.xml.gz"), "paths={paths:?}");
    assert!(paths.contains(&"/gzip-root-only"), "paths={paths:?}");
    assert!(paths.contains(&"/sitemap-extra.xml.gz"), "paths={paths:?}");
    assert!(paths.contains(&"/sitemap-http-encoded.xml.gz"), "paths={paths:?}");
    assert!(paths.contains(&"/large.xml.gz"), "paths={paths:?}");
    assert!(paths.contains(&"/files/"), "paths={paths:?}");
    assert!(paths.contains(&"/http-encoded/"), "paths={paths:?}");
    assert!(!paths.contains(&"/must-not-crawl"), "oversized sitemap was followed: {paths:?}");
    assert!(paths.contains(&"/admin/debug"), "paths={paths:?}");
    assert!(!paths.iter().any(|p| p.starts_with("/excluded")), "excluded path crawled: {paths:?}");
    assert!(crawled.iter().all(|e| e["host"] == "127.0.0.1" && e["actor_name"] == "fabian"));

    // Verify Site Map populated in-scope hierarchy
    let (sm_code, sm_body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/sitemap?in_scope_only=true"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(sm_code, 200);
    let sm: serde_json::Value = serde_json::from_str(&sm_body).unwrap();
    assert_eq!(sm["total_hosts"], 1);
    assert_eq!(sm["roots"][0]["host"], "127.0.0.1");
    assert_eq!(sm["roots"][0]["in_scope"], true);
    assert!(sm["total_nodes"].as_u64().unwrap() >= 10, "sm={sm}");
    assert!(sm["total_findings"].as_u64().unwrap() >= 5, "sm={sm}");

    // Verify findings include deduped site-wide checks + per-endpoint checks
    let (f_code, f_body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/findings"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(f_code, 200);
    let findings: Vec<serde_json::Value> = serde_json::from_str(&f_body).unwrap();
    let count_rule = |rule: &str| findings.iter().filter(|f| f["rule_id"] == rule).count();
    assert_eq!(count_rule("passive.missing_csp"), 1, "site-wide CSP should deduplicate once per origin");
    assert_eq!(count_rule("passive.cleartext_http"), 1, "site-wide HTTP check should deduplicate once per origin");
    assert_eq!(count_rule("passive.server_version_disclosure"), 1);
    assert_eq!(count_rule("passive.cleartext_password_form"), 1);
    assert_eq!(count_rule("passive.insecure_cookie"), 1);
    assert_eq!(count_rule("passive.directory_listing"), 1);
    assert_eq!(count_rule("passive.verbose_error"), 1);
    assert_eq!(count_rule("passive.exposed_git_config"), 1);
    let git_finding = findings.iter().find(|f| f["rule_id"] == "passive.exposed_git_config").unwrap();
    assert!(!git_finding["evidence"].as_str().unwrap().contains("synthetic-canary"));
    assert_eq!(count_rule("passive.exposed_git_head"), 1);
    let head_finding = findings.iter().find(|f| f["rule_id"] == "passive.exposed_git_head").unwrap();
    assert!(!head_finding["evidence"].as_str().unwrap().contains("synthetic-private-branch"));
    assert_eq!(count_rule("passive.exposed_git_index"), 1);
    let index_finding = findings.iter().find(|f| f["rule_id"] == "passive.exposed_git_index").unwrap();
    assert!(!index_finding["evidence"].as_str().unwrap().contains("010101"));
    assert_eq!(count_rule("passive.exposed_sqlite_database"), 1);
    let db_finding = findings.iter().find(|f| f["rule_id"] == "passive.exposed_sqlite_database").unwrap();
    assert!(!db_finding["evidence"].as_str().unwrap().contains("synthetic-db-canary"));
    assert_eq!(count_rule("passive.exposed_dotenv"), 1);
    let env_finding = findings.iter().find(|f| f["rule_id"] == "passive.exposed_dotenv").unwrap();
    assert!(!env_finding["evidence"].as_str().unwrap().contains("synthetic-env-canary"));
    assert_eq!(count_rule("passive.exposed_htpasswd"), 1);
    let htpasswd = findings.iter().find(|f| f["rule_id"] == "passive.exposed_htpasswd").unwrap();
    assert!(!htpasswd["evidence"].as_str().unwrap().contains("synthetic-operator"));
    assert!(!htpasswd["evidence"].as_str().unwrap().contains("ICuiDqc5"));
    assert_eq!(count_rule("passive.exposed_web_config"), 1);
    let web_config = findings.iter().find(|f| f["rule_id"] == "passive.exposed_web_config").unwrap();
    assert!(!web_config["evidence"].as_str().unwrap().contains("synthetic-web-config-canary"));
    assert_eq!(count_rule("passive.exposed_appsettings_credentials"), 1);
    let appsettings = findings.iter().find(|f| f["rule_id"] == "passive.exposed_appsettings_credentials").unwrap();
    assert!(!appsettings["evidence"].as_str().unwrap().contains("synthetic-appsettings-canary"));
    assert_eq!(count_rule("passive.exposed_actuator_env_value"), 1);
    let actuator = findings.iter().find(|f| f["rule_id"] == "passive.exposed_actuator_env_value").unwrap();
    assert!(!actuator["evidence"].as_str().unwrap().contains("synthetic-actuator-canary"));
    assert_eq!(count_rule("passive.exposed_phpinfo"), 1);
    let phpinfo = findings.iter().find(|f| f["rule_id"] == "passive.exposed_phpinfo").unwrap();
    assert!(!phpinfo["evidence"].as_str().unwrap().contains("synthetic-private-host"));
    assert_eq!(count_rule("passive.exposed_apache_server_status"), 1);
    let status = findings.iter().find(|f| f["rule_id"] == "passive.exposed_apache_server_status").unwrap();
    assert!(!status["evidence"].as_str().unwrap().contains("synthetic-private-host"));
    assert_eq!(count_rule("passive.exposed_prometheus_metrics"), 1);
    let metrics = findings.iter().find(|f| f["rule_id"] == "passive.exposed_prometheus_metrics").unwrap();
    assert!(!metrics["evidence"].as_str().unwrap().contains("synthetic_private_requests"));

    // Verify quickscan.start audit action was recorded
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
    let actions: Vec<serde_json::Value> = serde_json::from_str(&a_body).unwrap();
    assert!(actions.iter().any(|a| a["action_type"] == "quickscan.start"));

    server_handle.abort();
    node.shutdown();
}

#[tokio::test]
async fn quickscan_discovers_unlinked_openapi_get_paths_without_state_changing_requests() {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = [0u8; 4096];
                let n = socket.read(&mut request).await.unwrap_or(0);
                if n == 0 { return; }
                let line = String::from_utf8_lossy(&request[..n]).lines().next().unwrap_or("").to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let (status, content_type, body) = match path {
                    "/" => ("200 OK", "text/html", "<html><body>API home</body></html>"),
                    "/openapi.json" => ("200 OK", "application/json", r#"{"openapi":"3.1.0","servers":[{"url":"/api"}],"paths":{"/items":{"get":{},"post":{}},"/items/{id}":{"get":{}},"/write":{"post":{}}}}"#),
                    "/swagger.json" => ("200 OK", "application/json", r#"{"swagger":"2.0","basePath":"/api/v2","paths":{"/legacy":{"get":{},"post":{}},"/legacy/{id}":{"get":{}},"/write":{"post":{}}}}"#),
                    "/api/items" => ("200 OK", "application/json", "{\"items\":[]}"),
                    "/api/v2/legacy" => ("200 OK", "application/json", "{\"legacy\":[]}"),
                    _ => ("404 Not Found", "text/plain", "missing"),
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "openapi-crawl";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "openapi-crawl".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let request = serde_json::json!({
        "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl",
        "engine": "static", "max_depth": 1, "max_pages": 20,
    });
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
        Some(token), None, None, Some(&request.to_string())).await;
    assert_eq!(code, 200, "{body}");
    let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = job["id"].as_str().unwrap().to_string();
    for _ in 0..100 {
        if job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(job["status"], "completed", "{job}");
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges?source=crawler&limit=100"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let exchanges: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert!(exchanges.iter().any(|entry| entry["path"] == "/openapi.json"));
    assert!(exchanges.iter().any(|entry| entry["path"] == "/api/items"));
    assert!(exchanges.iter().any(|entry| entry["path"] == "/swagger.json"));
    assert!(exchanges.iter().any(|entry| entry["path"] == "/api/v2/legacy"));
    assert!(!exchanges.iter().any(|entry| entry["path"].as_str()
        .is_some_and(|path| path.contains('{') || path == "/api/write" || path == "/api/v2/write")));
    assert!(exchanges.iter().all(|entry| entry["method"] == "GET"));
    target.abort();
    node.shutdown();
}

#[tokio::test]
async fn quickscan_follows_linked_nested_openapi_without_spending_another_depth() {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = [0u8; 4096];
                let n = socket.read(&mut request).await.unwrap_or(0);
                if n == 0 { return; }
                let line = String::from_utf8_lossy(&request[..n]).lines().next().unwrap_or("").to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let (status, content_type, body) = match path {
                    "/" => ("200 OK", "text/html", "<a href='/docs/openapi.json'>API definition</a>"),
                    "/docs/openapi.json" => ("200 OK", "application/json", r#"{"openapi":"3.1.0","servers":[{"url":"/api/v3"}],"paths":{"/nested":{"get":{}},"/write":{"post":{}}}}"#),
                    "/api/v3/nested" => ("200 OK", "application/json", "{\"ok\":true}"),
                    _ => ("404 Not Found", "text/plain", "missing"),
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "nested-openapi-crawl";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "nested-openapi-crawl".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let request = serde_json::json!({
        "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl",
        "engine": "static", "max_depth": 1, "max_pages": 32,
    });
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
        Some(token), None, None, Some(&request.to_string())).await;
    assert_eq!(code, 200, "{body}");
    let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = job["id"].as_str().unwrap().to_string();
    for _ in 0..100 {
        if job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(job["status"], "completed", "{job}");
    assert_eq!(job["depth_reached"], 1, "{job}");
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges?source=crawler&limit=100"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let exchanges: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert!(exchanges.iter().any(|entry| entry["path"] == "/docs/openapi.json"));
    assert!(exchanges.iter().any(|entry| entry["path"] == "/api/v3/nested"));
    assert!(!exchanges.iter().any(|entry| entry["path"] == "/api/v3/write"));
    assert!(exchanges.iter().all(|entry| entry["method"] == "GET"));
    target.abort();
    node.shutdown();
}

#[tokio::test]
async fn quickscan_reads_renamed_json_spec_listed_in_sitemap() {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = [0u8; 4096];
                let n = socket.read(&mut request).await.unwrap_or(0);
                if n == 0 { return; }
                let line = String::from_utf8_lossy(&request[..n]).lines().next().unwrap_or("").to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let (status, content_type, body) = match path {
                    "/" => ("200 OK", "text/html", "<html>API home</html>".to_string()),
                    "/sitemap.xml" => ("200 OK", "application/xml", format!("<urlset><url><loc>http://127.0.0.1:{port}/docs/service-description.json</loc></url></urlset>")),
                    "/docs/service-description.json" => ("200 OK", "application/json", r#"{"openapi":"3.1.0","servers":[{"url":"/api/v4"}],"paths":{"/renamed":{"get":{}},"/write":{"post":{}}}}"#.to_string()),
                    "/api/v4/renamed" => ("200 OK", "application/json", "{\"ok\":true}".to_string()),
                    _ => ("404 Not Found", "text/plain", "missing".to_string()),
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "renamed-spec-crawl";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "renamed-spec-crawl".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let request = serde_json::json!({
        "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl",
        "engine": "static", "max_depth": 1, "max_pages": 32,
    });
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
        Some(token), None, None, Some(&request.to_string())).await;
    assert_eq!(code, 200, "{body}");
    let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = job["id"].as_str().unwrap().to_string();
    for _ in 0..100 {
        if job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(job["status"], "completed", "{job}");
    assert_eq!(job["depth_reached"], 1, "{job}");
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges?source=crawler&limit=100"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let exchanges: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert!(exchanges.iter().any(|entry| entry["path"] == "/docs/service-description.json"));
    assert!(exchanges.iter().any(|entry| entry["path"] == "/api/v4/renamed"));
    assert!(!exchanges.iter().any(|entry| entry["path"] == "/api/v4/write"));
    assert!(exchanges.iter().all(|entry| entry["method"] == "GET"));
    target.abort();
    node.shutdown();
}

#[tokio::test]
async fn quickscan_discovers_service_description_from_link_header() {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = [0u8; 4096];
                let n = socket.read(&mut request).await.unwrap_or(0);
                if n == 0 { return; }
                let line = String::from_utf8_lossy(&request[..n]).lines().next().unwrap_or("").to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let (status, content_type, body) = match path {
                    "/" => ("200 OK", "text/html", "<html>API home</html>"),
                    "/docs/api.json" => ("200 OK", "application/json", r#"{"openapi":"3.1.0","servers":[{"url":"/api/v5"}],"paths":{"/linked":{"get":{}},"/write":{"post":{}}}}"#),
                    "/api/v5/linked" => ("200 OK", "application/json", "{\"ok\":true}"),
                    _ => ("404 Not Found", "text/plain", "missing"),
                };
                let link = if path == "/" {
                    "Link: </skip>; rel=service-doc, </docs/api.json>; rel=\"service-desc\"\r\n"
                } else { "" };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{link}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "service-desc-crawl";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "service-desc-crawl".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let request = serde_json::json!({
        "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl",
        "engine": "static", "max_depth": 2, "max_pages": 32,
    });
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
        Some(token), None, None, Some(&request.to_string())).await;
    assert_eq!(code, 200, "{body}");
    let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = job["id"].as_str().unwrap().to_string();
    for _ in 0..100 {
        if job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(job["status"], "completed", "{job}");
    assert_eq!(job["depth_reached"], 2, "{job}");
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges?source=crawler&limit=100"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let exchanges: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert!(exchanges.iter().any(|entry| entry["path"] == "/docs/api.json"));
    assert!(exchanges.iter().any(|entry| entry["path"] == "/api/v5/linked"));
    assert!(!exchanges.iter().any(|entry| entry["path"] == "/skip" || entry["path"] == "/api/v5/write"));
    assert!(exchanges.iter().all(|entry| entry["method"] == "GET"));
    target.abort();
    node.shutdown();
}

#[tokio::test]
async fn static_quickscan_reaches_inline_script_endpoint_at_navigation_depth_one() {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = [0u8; 4096];
                let n = socket.read(&mut request).await.unwrap_or(0);
                if n == 0 { return; }
                let line = String::from_utf8_lossy(&request[..n]).lines().next().unwrap_or("").to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let (status, content_type, body) = match path {
                    "/" => ("200 OK", "text/html", "<html><script>fetch('/api/inline-only')</script><script type='application/json'>{\"next\":\"/api/data-only\"}</script><button hx-get='/partials/htmx-only'>Load</button><button data-hx-get='/partials/data-hx-only'>Load</button><button hx-post='/api/mutate'>Write</button></html>"),
                    "/api/inline-only" => ("200 OK", "application/json", "{\"ok\":true}"),
                    "/partials/htmx-only" | "/partials/data-hx-only" => ("200 OK", "text/html", "<p>Part</p>"),
                    _ => ("404 Not Found", "text/plain", "missing"),
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "inline-script-crawl";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "inline-script-crawl".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let request = serde_json::json!({
        "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl",
        "engine": "static", "max_depth": 1, "max_pages": 24,
    });
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
        Some(token), None, None, Some(&request.to_string())).await;
    assert_eq!(code, 200, "{body}");
    let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = job["id"].as_str().unwrap().to_string();
    for _ in 0..100 {
        if job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(job["status"], "completed", "{job}");
    assert_eq!(job["depth_reached"], 1, "{job}");
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges?source=crawler&limit=100"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let exchanges: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert!(exchanges.iter().any(|entry| entry["path"] == "/api/inline-only"));
    assert!(exchanges.iter().any(|entry| entry["path"] == "/partials/htmx-only"));
    assert!(exchanges.iter().any(|entry| entry["path"] == "/partials/data-hx-only"));
    assert!(!exchanges.iter().any(|entry| entry["path"] == "/api/data-only"));
    assert!(!exchanges.iter().any(|entry| entry["path"] == "/api/mutate"));
    assert!(exchanges.iter().all(|entry| entry["method"] == "GET"));
    target.abort();
    node.shutdown();
}

#[tokio::test]
async fn sitemap_indexes_seed_pages_without_spending_navigation_depth_and_report_partial_budget() {
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let server_hits = Arc::clone(&hits);
    let target = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break; };
            let hits = Arc::clone(&server_hits);
            tokio::spawn(async move {
                let mut request = [0u8; 2048];
                let count = socket.read(&mut request).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..count]);
                let path = request.lines().next()
                    .and_then(|line| line.split_whitespace().nth(1)).unwrap_or("/");
                hits.lock().unwrap().push(path.to_string());
                let (content_type, body): (&str, String) = match path {
                    "/" => ("text/html", "<html><body><a href='/catalog/'>Catalog</a></body></html>".into()),
                    "/robots.txt" => ("text/plain", "Sitemap: /sitemap.xml\nSitemap: /sitemap.txt".into()),
                    "/sitemap.xml" => ("application/xml", "<sitemapindex><sitemap><loc>/nested-index.xml</loc></sitemap></sitemapindex>".into()),
                    "/sitemap.txt" => ("text/plain", format!("http://127.0.0.1:{target_port}/text-only?one=1&two=2\nhttp://outofscope.invalid/text-escape\n")),
                    "/nested-index.xml" => ("application/xml", "<sm:sitemapindex xmlns:sm='http://www.sitemaps.org/schemas/sitemap/0.9'><sm:sitemap><sm:loc>/deep-index.xml</sm:loc></sm:sitemap></sm:sitemapindex>".into()),
                    "/deep-index.xml" => ("application/xml", "<sm:urlset xmlns:sm='http://www.sitemaps.org/schemas/sitemap/0.9' xmlns:image='http://www.google.com/schemas/sitemap-image/1.1' xmlns:xhtml='http://www.w3.org/1999/xhtml'><sm:url><sm:loc>/catalog/</sm:loc><xhtml:link rel='alternate' hreflang='fr' href='/fr?one=1&amp;two=2'/></sm:url><sm:url><sm:loc>/catalog/query?one=1&amp;two=2</sm:loc></sm:url><sm:url><image:loc>/image-extension-without-suffix</image:loc></sm:url><sm:url><sm:loc>http://outofscope.invalid/escape</sm:loc></sm:url></sm:urlset>".into()),
                    "/catalog/" => ("text/html", "<html><a href='/catalog/one'>One</a></html>".into()),
                    "/catalog/query?one=1&two=2" => ("text/html", "<html>Query target</html>".into()),
                    "/fr?one=1&two=2" => ("text/html", "<html>Alternate language</html>".into()),
                    "/text-only?one=1&two=2" => ("text/html", "<html>Text sitemap page</html>".into()),
                    "/catalog/one" => ("text/html", "<html><a href='/catalog/two'>Two</a></html>".into()),
                    "/catalog/two" => ("text/html", "<html><a href='/catalog/three'>Three</a></html>".into()),
                    "/catalog/three" => ("text/html", "<html>Too deep</html>".into()),
                    _ => ("text/plain", "not found".into()),
                };
                let status = if body == "not found" { "404 Not Found" } else { "200 OK" };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });

    let token = "sitemap-depth-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "sitemap-depth".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();

    async fn run_job(addr: std::net::SocketAddr, pid: &str, token: &str, target_port: u16, start_path: &str, max_pages: u32) -> serde_json::Value {
        let request = format!(r#"{{"target":"http://127.0.0.1:{target_port}{start_path}","mode":"crawl","max_depth":2,"max_pages":{max_pages},"concurrency":4}}"#);
        let (code, response) = http_call(addr, "POST", &format!("/api/projects/{pid}/quickscan"), Some(token), None, None, Some(&request)).await;
        assert_eq!(code, 200, "{response}");
        let mut job: serde_json::Value = serde_json::from_str(&response).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..100 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, response) = http_call(addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"), Some(token), None, None, None).await;
            assert_eq!(code, 200, "{response}");
            job = serde_json::from_str(&response).unwrap();
        }
        job
    }

    let complete = run_job(node.api_addr, &pid, token, target_port, "/", 30).await;
    assert_eq!(complete["status"], "completed", "{complete}");
    assert_eq!(complete["depth_reached"], 2, "{complete}");
    assert_eq!(complete["pages_by_depth"], serde_json::json!([5, 1, 1]), "{complete}");
    let (code, response) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges?source=crawler&limit=100"), Some(token), None, None, None).await;
    assert_eq!(code, 200);
    let exchanges: Vec<serde_json::Value> = serde_json::from_str(&response).unwrap();
    let paths: Vec<&str> = exchanges.iter().filter_map(|exchange| exchange["path"].as_str()).collect();
    for expected in ["/sitemap.xml", "/sitemap.txt", "/nested-index.xml", "/deep-index.xml", "/catalog/", "/catalog/query", "/fr", "/text-only", "/catalog/one", "/catalog/two"] {
        assert!(paths.contains(&expected), "missing {expected}: {paths:?}");
    }
    assert_eq!(paths.iter().filter(|path| **path == "/catalog/").count(), 1, "duplicate fetch after sitemap depth promotion: {paths:?}");
    assert!(!paths.contains(&"/catalog/three"), "depth limit ignored: {paths:?}");
    assert!(!paths.contains(&"/image-extension-without-suffix"), "image extension treated as page: {paths:?}");
    assert!(exchanges.iter().all(|exchange| exchange["host"] == "127.0.0.1"));

    hits.lock().unwrap().clear();
    let direct = run_job(node.api_addr, &pid, token, target_port, "/sitemap.xml", 30).await;
    assert_eq!(direct["status"], "completed", "{direct}");
    assert_eq!(direct["depth_reached"], 2, "{direct}");
    assert_eq!(direct["pages_by_depth"], serde_json::json!([4, 1, 1]), "{direct}");
    let direct_paths = hits.lock().unwrap().clone();
    assert!(direct_paths.iter().any(|path| path == "/catalog/query?one=1&two=2"), "namespaced query location was not fetched: {direct_paths:?}");
    assert!(direct_paths.iter().any(|path| path == "/fr?one=1&two=2"), "alternate page was not fetched: {direct_paths:?}");
    assert!(direct_paths.iter().any(|path| path == "/text-only?one=1&two=2"), "text sitemap page was not fetched: {direct_paths:?}");
    assert!(direct_paths.iter().any(|path| path == "/catalog/two"), "direct sitemap seed lost crawl depth: {direct_paths:?}");
    assert!(!direct_paths.iter().any(|path| path == "/catalog/three"), "direct sitemap seed exceeded depth: {direct_paths:?}");

    hits.lock().unwrap().clear();
    let direct_text = run_job(node.api_addr, &pid, token, target_port, "/sitemap.txt", 30).await;
    assert_eq!(direct_text["status"], "completed", "{direct_text}");
    assert_eq!(direct_text["depth_reached"], 2, "{direct_text}");
    let text_paths = hits.lock().unwrap().clone();
    assert!(text_paths.iter().any(|path| path == "/text-only?one=1&two=2"), "direct text sitemap lost its page: {text_paths:?}");
    assert!(!text_paths.iter().any(|path| path == "/catalog/three"), "direct text sitemap exceeded depth: {text_paths:?}");

    hits.lock().unwrap().clear();
    let partial = run_job(node.api_addr, &pid, token, target_port, "/", 3).await;
    assert_eq!(partial["status"], "incomplete", "{partial}");
    assert!(partial["error_text"].as_str().unwrap().contains("crawl page limit of 3"), "{partial}");
    assert_eq!(partial["pages_crawled"], 3);
    assert_eq!(partial["depth_reached"], 0, "{partial}");
    assert_eq!(partial["pages_by_depth"], serde_json::json!([1]), "{partial}");

    node.shutdown();
    target.abort();
}

#[tokio::test]
async fn quickscan_follows_json_next_urls_without_html_or_link_headers() {
    use std::sync::{Arc, Mutex};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let outside = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let outside_port = outside.local_addr().unwrap().port();
    let outside_hits = Arc::new(AtomicUsize::new(0));
    let outside_seen = Arc::clone(&outside_hits);
    let outside_server = tokio::spawn(async move {
        while let Ok((_socket, _)) = outside.accept().await {
            outside_seen.fetch_add(1, Ordering::SeqCst);
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&hits);
    let first_page = format!(r#"{{"items":[1],"links":{{"next":{{"href":"?page=2"}}}},"next_url":"http://127.0.0.1:{outside_port}/escape","next_cursor":"opaque"}}"#);
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            let first_page = first_page.clone();
            tokio::spawn(async move {
                let mut raw = [0u8; 2048];
                let n = socket.read(&mut raw).await.unwrap_or(0);
                if n == 0 { return; }
                let path = String::from_utf8_lossy(&raw[..n]).lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                seen.lock().unwrap().push(path.clone());
                let (status, body) = match path.as_str() {
                    "/api/list?page=1" => ("200 OK", first_page.as_str()),
                    "/api/list?page=2" => ("200 OK", r#"{"pagination":{"next":"/api/list?page=3"},"items":[2]}"#),
                    "/api/list?page=3" => ("200 OK", r#"{"items":[3]}"#),
                    _ => ("404 Not Found", "missing"),
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "json-next-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "json-next-test".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    for depth in [0, 1, 2] {
        hits.lock().unwrap().clear();
        let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
            Some(token), None, None, Some(&serde_json::json!({
                "target": format!("http://127.0.0.1:{port}/api/list?page=1"),
                "mode": "crawl", "max_depth": depth, "max_pages": 20,
            }).to_string())).await;
        assert_eq!(code, 200, "{body}");
        let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..200 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
                Some(token), None, None, None).await;
            assert_eq!(code, 200, "{body}");
            job = serde_json::from_str(&body).unwrap();
        }
        assert_eq!(job["status"], "completed", "{job}");
        let paths = hits.lock().unwrap().clone();
        assert!(paths.contains(&"/api/list?page=1".to_string()), "{paths:?}");
        assert_eq!(paths.contains(&"/api/list?page=2".to_string()), depth >= 1, "{paths:?}");
        assert_eq!(paths.contains(&"/api/list?page=3".to_string()), depth >= 2, "{paths:?}");
        assert_eq!(outside_hits.load(Ordering::SeqCst), 0);
        assert_eq!(job["depth_reached"], depth, "{job}");
    }
    node.shutdown();
    server.abort();
    outside_server.abort();
}

#[tokio::test]
async fn static_quickscan_follows_safe_get_submitter_overrides() {
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let seen = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut raw = [0u8; 4096];
                let n = socket.read(&mut raw).await.unwrap_or(0);
                if n == 0 { return; }
                let line = String::from_utf8_lossy(&raw[..n]);
                let mut parts = line.lines().next().unwrap_or("").split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                seen.lock().unwrap().push((method, path.clone()));
                let body = if path == "/start" {
                    r#"<base href="/assets/">
                    <form method="GET"><input name="section" value="one"></form>
                    <form method="POST" action="/write">
                      <input name="view" value="summary">
                      <button formaction="/read" formmethod="GET">Read</button>
                      <button formaction="/write-other">Write</button>
                      <input type="image" formaction="/image-read" formmethod="GET">
                    </form>
                    <form method="GET" action="/search">
                      <input type="search" name="q" value="red &amp; blue">
                      <button formaction="/alternate">Alternate</button>
                      <button formaction="/mutate" formmethod="POST">Mutate</button>
                      <button formaction="/disabled" disabled>Disabled</button>
                    </form>
                    <form method="GET" action="/actions">
                      <input name="view" value="summary">
                      <button name="mode" value="one">One</button>
                      <button name="mode" value="two">Two</button>
                    </form>
                    <form method="GET" action="/filters">
                      <input type="checkbox" name="tag" value="red" checked>
                      <input type="checkbox" name="tag" value="blue">
                      <input type="radio" name="sort" value="recent" checked>
                      <input type="radio" name="sort" value="old">
                    </form>
                    <form method="GET" action="/select-filter">
                      <input name="q" value="red">
                      <select name="category"><option value="all">All</option>
                        <option value="books" selected>Books</option></select>
                    </form>
                    <form method="GET" action="/notes">
                      <textarea name="body">red &amp; blue</textarea>
                    </form>"#
                } else { "<html>ok</html>" };
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "static-form-override-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "static-form-override-test".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
        Some(token), None, None, Some(&serde_json::json!({
            "target": format!("http://127.0.0.1:{port}/start"),
            "mode": "crawl", "engine": "static", "max_depth": 1, "max_pages": 40,
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = job["id"].as_str().unwrap().to_string();
    for _ in 0..200 {
        if job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(job["status"], "completed", "{job}");
    assert_eq!(job["depth_reached"], 1, "{job}");
    let paths = hits.lock().unwrap().clone();
    for path in ["/start", "/read", "/image-read", "/search", "/alternate",
        "/read?view=summary", "/image-read?view=summary&x=0&y=0",
        "/search?q=red+%26+blue", "/alternate?q=red+%26+blue",
        "/actions?view=summary&mode=one", "/actions?view=summary&mode=two",
        "/filters?tag=red&sort=recent", "/select-filter?q=red&category=books",
        "/notes?body=red+%26+blue", "/start?section=one"] {
        assert!(paths.contains(&("GET".into(), path.into())), "{path}: {paths:?}");
    }
    for path in ["/write", "/write-other", "/mutate", "/disabled"] {
        assert!(!paths.iter().any(|(_, seen)| seen == path), "{path}: {paths:?}");
    }
    assert!(paths.iter().all(|(method, _)| method == "GET"), "{paths:?}");
    node.shutdown();
    server.abort();
}

#[tokio::test]
async fn quickscan_follows_next_link_header_with_depth_and_scope_gates() {
    use std::sync::{Arc, Mutex};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let outside = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let outside_port = outside.local_addr().unwrap().port();
    let outside_hits = Arc::new(AtomicUsize::new(0));
    let outside_seen = Arc::clone(&outside_hits);
    let outside_server = tokio::spawn(async move {
        while let Ok((_socket, _)) = outside.accept().await {
            outside_seen.fetch_add(1, Ordering::SeqCst);
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&hits);
    let page_one_links = format!("Link: </api/items?page=2>; rel=\"next\"; title=\"a,b\", </skip>; rel=prev\r\nLink: </custom/catalog.xml>; rel=\"alternate sitemap\", </bad.xml>; rel=canonical, </feed.json>; rel=sitemap\r\nLink: <http://127.0.0.1:{outside_port}/escape.xml>; rel=sitemap\r\n");
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            let page_one_links = page_one_links.clone();
            tokio::spawn(async move {
                let mut raw = [0u8; 2048];
                let n = socket.read(&mut raw).await.unwrap_or(0);
                if n == 0 { return; }
                let path = String::from_utf8_lossy(&raw[..n]).lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                seen.lock().unwrap().push(path.clone());
                let (status, content_type, headers, body) = if path == "/api/items?page=1" {
                    ("200 OK", "application/json", page_one_links.as_str(), "{\"items\":[1]}")
                } else if path == "/api/items?page=2" {
                    ("200 OK", "application/json", "", "{\"items\":[2]}")
                } else if path == "/custom/catalog.xml" {
                    ("200 OK", "application/xml", "", "<urlset><url><loc>/hidden</loc></url></urlset>")
                } else if path == "/hidden" {
                    ("200 OK", "text/html", "", "<html>Hidden sitemap page</html>")
                } else { ("404 Not Found", "text/plain", "", "missing") };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "link-next-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "link-next-test".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    for depth in [0, 1] {
        hits.lock().unwrap().clear();
        let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
            Some(token), None, None, Some(&serde_json::json!({
                "target": format!("http://127.0.0.1:{port}/api/items?page=1"),
                "mode": "crawl", "max_depth": depth, "max_pages": 30,
            }).to_string())).await;
        assert_eq!(code, 200, "{body}");
        let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..200 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
                Some(token), None, None, None).await;
            assert_eq!(code, 200, "{body}");
            job = serde_json::from_str(&body).unwrap();
        }
        assert_eq!(job["status"], "completed", "{job}");
        let paths = hits.lock().unwrap().clone();
        assert!(paths.contains(&"/api/items?page=1".to_string()), "{paths:?}");
        assert_eq!(paths.contains(&"/api/items?page=2".to_string()), depth == 1, "{paths:?}");
        assert_eq!(paths.contains(&"/custom/catalog.xml".to_string()), depth == 1, "{paths:?}");
        assert_eq!(paths.contains(&"/hidden".to_string()), depth == 1, "{paths:?}");
        assert!(!paths.contains(&"/bad.xml".to_string()), "{paths:?}");
        assert!(!paths.contains(&"/feed.json".to_string()), "{paths:?}");
        assert!(!paths.contains(&"/skip".to_string()), "{paths:?}");
        assert_eq!(job["depth_reached"], depth, "{job}");
        assert_eq!(outside_hits.load(Ordering::SeqCst), 0);
    }
    node.shutdown();
    server.abort();
    outside_server.abort();
}

#[tokio::test]
async fn quickscan_follows_web_manifest_entries_with_depth_and_scope() {
    use spidertron_proxy::wire::read_raw_http_request;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    let outside = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let outside_port = outside.local_addr().unwrap().port();
    let outside_hits = Arc::new(AtomicUsize::new(0));
    let outside_seen = Arc::clone(&outside_hits);
    let outside_server = tokio::spawn(async move {
        while let Ok((_socket, _)) = outside.accept().await {
            outside_seen.fetch_add(1, Ordering::SeqCst);
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&hits);
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let path = String::from_utf8_lossy(&raw).lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                seen.lock().unwrap().push(path.clone());
                let (status, content_type, body) = match path.as_str() {
                    "/" => ("200 OK", "text/html", "<html><link rel='manifest' href='/assets/app.webmanifest'><link rel='manifest' href='/assets/bad.webmanifest'><a href='/data.json'>Data</a></html>".to_string()),
                    "/assets/app.webmanifest" => ("200 OK", "application/manifest+json", serde_json::json!({
                        "start_url": "../dashboard?view=main",
                        "shortcuts": [
                            {"name": "Settings", "url": "../settings"},
                            {"name": "Outside", "url": format!("http://127.0.0.1:{outside_port}/shortcut-escape")},
                            {"url": "/unnamed"},
                        ],
                    }).to_string()),
                    "/assets/bad.webmanifest" => ("200 OK", "application/manifest+json", format!(r#"{{"start_url":"http://127.0.0.1:{outside_port}/escape"}}"#)),
                    "/data.json" => ("200 OK", "application/json", r#"{"start_url":"/phantom"}"#.to_string()),
                    "/dashboard?view=main" => ("200 OK", "text/html", "<html>Manifest entry page</html>".to_string()),
                    "/settings" => ("200 OK", "text/html", "<html>Manifest shortcut page</html>".to_string()),
                    _ => ("404 Not Found", "text/plain", "missing".to_string()),
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "manifest-start-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "manifest-start-test".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    for depth in [1, 2] {
        hits.lock().unwrap().clear();
        let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
            Some(token), None, None, Some(&serde_json::json!({
                "target": format!("http://127.0.0.1:{port}/"),
                "mode": "crawl", "max_depth": depth, "max_pages": 30,
            }).to_string())).await;
        assert_eq!(code, 200, "{body}");
        let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..200 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
                Some(token), None, None, None).await;
            assert_eq!(code, 200, "{body}");
            job = serde_json::from_str(&body).unwrap();
        }
        assert_eq!(job["status"], "completed", "{job}");
        let paths = hits.lock().unwrap().clone();
        assert!(paths.contains(&"/assets/app.webmanifest".to_string()), "{paths:?}");
        assert!(paths.contains(&"/assets/bad.webmanifest".to_string()), "{paths:?}");
        assert!(paths.contains(&"/data.json".to_string()), "{paths:?}");
        assert_eq!(paths.contains(&"/dashboard?view=main".to_string()), depth == 2, "{paths:?}");
        assert_eq!(paths.contains(&"/settings".to_string()), depth == 2, "{paths:?}");
        assert!(!paths.contains(&"/unnamed".to_string()), "{paths:?}");
        assert!(!paths.contains(&"/phantom".to_string()), "{paths:?}");
        assert_eq!(outside_hits.load(Ordering::SeqCst), 0);
    }
    node.shutdown();
    target.abort();
    outside_server.abort();
}

#[tokio::test]
async fn quickscan_crawls_large_sitemap_with_configured_page_budget() {
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = listener.local_addr().unwrap().port();
    let sitemap = format!("<urlset>{}</urlset>", (0..260)
        .map(|n| format!("<url><loc>/entry/{n}</loc></url>"))
        .collect::<String>());
    let hits = Arc::new(Mutex::new(HashSet::<String>::new()));
    let server_hits = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let sitemap = sitemap.clone();
            let hits = Arc::clone(&server_hits);
            tokio::spawn(async move {
                let mut raw = [0u8; 2048];
                let n = socket.read(&mut raw).await.unwrap_or(0);
                if n == 0 { return; }
                let request = String::from_utf8_lossy(&raw[..n]);
                let path = request.lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/");
                if path.starts_with("/entry/") {
                    hits.lock().unwrap().insert(path.to_string());
                }
                let (content_type, body) = if path == "/sitemap.xml" {
                    ("application/xml", sitemap.as_str())
                } else if path == "/" || path.starts_with("/entry/") {
                    ("text/html", "<html>fixture</html>")
                } else {
                    ("text/plain", "missing")
                };
                let status = match (path, body) {
                    ("/entry/259", _) => "403 Forbidden",
                    (_, "missing") => "404 Not Found",
                    _ => "200 OK",
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "large-sitemap-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "large-sitemap".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let target = format!("http://127.0.0.1:{target_port}/");
    let request = serde_json::json!({
        "target": target, "mode": "crawl", "max_depth": 1,
        "max_pages": 300, "concurrency": 16,
    });
    let (code, body) = http_call(node.api_addr, "POST",
        &format!("/api/projects/{pid}/quickscan"), Some(token), None, None,
        Some(&request.to_string())).await;
    assert_eq!(code, 200, "{body}");
    let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = job["id"].as_str().unwrap().to_string();
    for _ in 0..2000 {
        if job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (code, body) = http_call(node.api_addr, "GET",
            &format!("/api/projects/{pid}/quickscan/{id}"), Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(job["status"], "completed", "{}", job["error_text"]);
    assert_eq!(job["max_pages"], 300);
    assert!(job["pages_crawled"].as_u64().unwrap() > 250, "{job}");
    assert_eq!(hits.lock().unwrap().len(), 260);
    assert_eq!(job["http_status_counts_by_depth"], serde_json::json!([{"200": 260, "403": 1}]));
    assert!(hits.lock().unwrap().contains("/entry/259"));
    assert!(job["pages_by_depth"][0].as_u64().unwrap() > 250);
    let samples = job["page_samples_by_depth"][0].as_array().unwrap();
    assert_eq!(samples.len(), 8);
    let ids: HashSet<_> = samples.iter().map(|sample| sample["exchange_id"].as_str().unwrap()).collect();
    assert_eq!(ids.len(), 8);
    for sample in samples {
        let detail = node.runtime.store.get_exchange(&pid, sample["exchange_id"].as_str().unwrap()).unwrap().unwrap();
        assert_eq!(sample["sequence_num"].as_i64(), Some(detail.summary.sequence_num));
        assert!(detail.summary.path == "/" || detail.summary.path.starts_with("/entry/"));
    }


    let (code, tree_body) = http_call(node.api_addr, "GET",
        &format!("/api/projects/{pid}/sitemap"), Some(token), None, None, None).await;
    assert_eq!(code, 200, "{tree_body}");
    let tree: serde_json::Value = serde_json::from_str(&tree_body).unwrap();
    let host_id = tree["roots"][0]["id"].as_str().unwrap();
    for invalid in [0, 5001] {
        let (code, body) = http_call(node.api_addr, "POST",
            &format!("/api/projects/{pid}/sitemap/audit"), Some(token), None, None,
            Some(&serde_json::json!({"node_id": host_id, "max_audit_items": invalid}).to_string())).await;
        assert_eq!(code, 400, "{body}");
        assert!(body.contains("max_audit_items"), "{body}");
    }
    async fn selected_audit(addr: std::net::SocketAddr, pid: &str, token: &str,
        host_id: &str, max_audit_items: u32) -> serde_json::Value {
        let request = serde_json::json!({
            "node_id": host_id, "audit_level": "passive", "max_audit_items": max_audit_items,
        });
        let (code, body) = http_call(addr, "POST", &format!("/api/projects/{pid}/sitemap/audit"),
            Some(token), None, None, Some(&request.to_string())).await;
        assert_eq!(code, 200, "{body}");
        let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..3000 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let (code, body) = http_call(addr, "GET",
                &format!("/api/projects/{pid}/quickscan/{id}"), Some(token), None, None, None).await;
            assert_eq!(code, 200, "{body}");
            job = serde_json::from_str(&body).unwrap();
        }
        assert_ne!(job["status"], "running", "{}", job["error_text"]);
        job
    }
    let capped = selected_audit(node.api_addr, &pid, token, host_id, 1).await;
    assert_eq!(capped["status"], "incomplete", "{capped}");
    assert_eq!(capped["audit_items_total"], 1);
    assert!(capped["error_text"].as_str().unwrap().contains("limited to 1"));
    let before: HashSet<_> = node.runtime.store.list_findings(&pid).unwrap()
        .into_iter().map(|finding| finding.id).collect();
    let full = selected_audit(node.api_addr, &pid, token, host_id, 300).await;
    assert_eq!(full["status"], "completed", "{}", full["error_text"]);
    assert_eq!(full["depth_reached"], 0, "{full}");
    assert_eq!(full["pages_by_depth"], serde_json::json!([]), "{full}");
    assert_eq!(full["max_audit_items"], 300);
    assert_eq!(full["audit_items_total"], job["pages_crawled"]);
    assert_eq!(full["audit_items_done"], full["audit_items_total"]);
    assert_eq!(full["audit_requests_sent"], 0);
    assert_eq!(hits.lock().unwrap().len(), 260, "passive selected audit sent target traffic");
    let new_findings: Vec<_> = node.runtime.store.list_findings(&pid).unwrap()
        .into_iter().filter(|finding| !before.contains(&finding.id)).collect();
    let expected_ids: HashSet<_> = new_findings.iter().map(|finding| finding.id.as_str()).collect();
    let mut linked_ids = HashSet::new();
    let mut retained_exchanges = HashSet::new();
    for analyzer in full["passive_check_coverage"].as_array().unwrap() {
        assert!(analyzer["responses_omitted"].as_u64().unwrap() > 0);
        if analyzer["check_id"] == "passive.security_headers" {
            let inspected = analyzer["responses_inspected"].as_u64().unwrap();
            let totals = &analyzer["header_check_totals"];
            assert_eq!(totals.as_object().unwrap().len(), 5);
            assert_eq!(totals["missing_csp"], serde_json::json!({
                "signal": 261, "no_signal": 0, "not_applicable": inspected - 261
            }));
            assert_eq!(totals["empty_csp"]["not_applicable"], inspected);
        } else {
            assert!(analyzer.get("header_check_totals").is_none());
        }
        for sample in analyzer["recent_responses"].as_array().unwrap() {
            retained_exchanges.insert(sample["exchange_id"].as_str().unwrap());
        }
        if let Some(ids) = analyzer["finding_ids"].as_array() {
            for id in ids {
                assert!(linked_ids.insert(id.as_str().unwrap()));
            }
        }
    }
    assert_eq!(linked_ids, expected_ids);
    assert_eq!(linked_ids.len() as u64, full["findings_count"].as_u64().unwrap());
    assert!(new_findings.iter().any(|finding|
        finding.exchange_id.as_deref().is_some_and(|id| !retained_exchanges.contains(id))));
    node.shutdown();
    server.abort();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn browser_quickscan_image_submitters_use_zero_coordinates_with_post_opt_in() {
    use std::sync::{Arc, Mutex};
    use spidertron_core::http::find_header_end;
    use spidertron_proxy::wire::read_raw_http_request;
    use tokio::net::TcpListener;

    if !["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"]
        .iter().any(|path| std::path::Path::new(path).is_file()) { return; }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                let body = find_header_end(&raw).map(|(_, start, _)|
                    String::from_utf8_lossy(&raw[start..]).to_string()).unwrap_or_default();
                seen.lock().unwrap().push(format!("{line}|{body}"));
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let (kind, response_body) = if path == "/" {
                    ("text/html", r#"<html><body>
                        <form id="image-get" action="/image-get" method="GET">
                          <input name="q" value="map">
                          <input type="image" name="point" alt="Go" width="12" height="12"
                            src="data:image/gif;base64,R0lGODlhAQABAAD/ACwAAAAAAQABAAACADs=">
                        </form>
                        <form action="/image-post" method="POST">
                          <input name="q" value="map">
                          <input type="image" name="point" alt="Go" width="12" height="12"
                            src="data:image/gif;base64,R0lGODlhAQABAAD/ACwAAAAAAQABAAACADs=">
                        </form>
                        <script>
                        document.getElementById('image-get').addEventListener('submit', () => {
                          fetch('/api/get-image');
                        });
                        </script></body></html>"#)
                } else if path == "/api/get-image" {
                    ("application/json", "{}")
                } else { ("text/html", "<html>result</html>") };
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}", response_body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "image-submitters-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "image-submitters-test".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    for opt_in in [false, true] {
        hits.lock().unwrap().clear();
        let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
            Some(token), None, None, Some(&serde_json::json!({
                "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl",
                "engine": "browser", "allow_state_changing": opt_in,
                "max_depth": 1, "max_pages": 24,
            }).to_string())).await;
        assert_eq!(code, 200, "{body}");
        let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..600 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
                Some(token), None, None, None).await;
            assert_eq!(code, 200, "{body}");
            job = serde_json::from_str(&body).unwrap();
        }
        assert_eq!(job["status"], "completed", "{job}");
        assert_eq!(job["browser_get_forms_submitted"], 1, "{job}");
        assert_eq!(job["browser_forms_attempted"], u32::from(opt_in), "{job}");
        let paths = hits.lock().unwrap().clone();
        for request in ["GET /api/get-image HTTP/1.1|",
            "GET /image-get?q=map&point.x=0&point.y=0 HTTP/1.1|"] {
            assert_eq!(paths.iter().filter(|line| line == &&request.to_string()).count(), 1,
                "{request}: {paths:?}");
        }
        assert_eq!(paths.iter().filter(|line|
            *line == "POST /image-post HTTP/1.1|q=map&point.x=0&point.y=0").count(),
            usize::from(opt_in), "{paths:?}");
        let transitions = job["browser_coverage"]["transitions"].as_array().unwrap();
        assert!(transitions.iter().any(|edge| edge["action"] == "get-form:0:0"), "{job}");
        assert_eq!(transitions.iter().any(|edge| edge["action"] == "post-form:1:0"), opt_in, "{job}");
    }
    node.shutdown();
    server.abort();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn browser_quickscan_post_submitters_require_opt_in_and_preserve_button_values() {
    use std::sync::{Arc, Mutex};
    use spidertron_core::http::find_header_end;
    use spidertron_proxy::wire::read_raw_http_request;
    use tokio::net::TcpListener;

    if !["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"]
        .iter().any(|path| std::path::Path::new(path).is_file()) { return; }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                let body = find_header_end(&raw).map(|(_, start, _)|
                    String::from_utf8_lossy(&raw[start..]).to_string()).unwrap_or_default();
                seen.lock().unwrap().push(format!("{line}|{body}"));
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let (status, kind, response_body) = if path == "/" {
                    ("200 OK", "text/html", r#"<html><body>
                        <form action="/submit" method="POST">
                          <input name="q" value="term">
                          <button type="submit" name="action" value="one">One</button>
                          <button type="submit" name="action" value="two" formaction="/alternate">Two</button>
                          <button type="submit" name="action" value="safe" formmethod="GET" formaction="/safe">Safe</button>
                          <button type="submit" name="action" value="disabled" disabled>Disabled</button>
                          <button type="submit" name="action" value="multipart" formenctype="multipart/form-data">Multipart</button>
                        </form>
                        <form id="second-step" action="/step-two" method="POST" style="display:none">
                          <input name="step" value="two">
                        </form>
                        <form id="handlers" action="/handler-base" method="POST">
                          <input name="q" value="value">
                          <input type="hidden" id="elements"><input type="hidden" id="querySelector">
                          <input type="hidden" id="getClientRects"><input type="hidden" id="checkValidity">
                          <input type="hidden" id="requestSubmit"><input type="hidden" id="addEventListener">
                          <input type="hidden" id="method"><input type="hidden" id="action">
                          <input type="hidden" id="enctype">
                          <button type="submit" value="shadow-one">Shadow one</button>
                          <button type="submit" value="shadow-two">Shadow two</button>
                        </form>
                        <form action="/validation-submit" method="POST">
                          <input name="q" required value="">
                          <button type="submit" name="action" value="bypass" formnovalidate>Bypass</button>
                          <button type="submit" name="action" value="blocked">Blocked</button>
                        </form>
                        <form action="/form-novalidate" method="POST" novalidate>
                          <input name="q" required value="">
                        </form>
                        <script>
                        EventTarget.prototype.addEventListener.call(document.getElementById('handlers'), 'submit', event => {
                          document.getElementById('second-step').style.display = 'block';
                          fetch('/api/' + event.submitter.value);
                        });
                        </script></body></html>"#)
                } else if path.starts_with("/api/") {
                    ("200 OK", "application/json", "{}")
                } else if path.starts_with("/safe") || path == "/submit"
                    || path == "/alternate" || path == "/handler-base" || path == "/step-two"
                    || path == "/validation-submit" || path == "/form-novalidate" {
                    ("200 OK", "text/html", "<html>result</html>")
                } else { ("404 Not Found", "text/plain", "missing") };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}", response_body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "post-submitters-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "post-submitters-test".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
        Some(token), None, None, Some(&serde_json::json!({
            "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl",
            "engine": "browser", "max_depth": 1, "max_pages": 2,
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let mut prioritized: serde_json::Value = serde_json::from_str(&body).unwrap();
    let prioritized_id = prioritized["id"].as_str().unwrap().to_string();
    let prioritized_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(90);
    while prioritized["status"] == "running" {
        assert!(tokio::time::Instant::now() < prioritized_deadline,
            "prioritized browser crawl exceeded its deadline: {prioritized}");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{prioritized_id}"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        prioritized = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(prioritized["status"], "incomplete", "{prioritized}");
    assert_eq!(prioritized["pages_crawled"], 2);
    assert!(prioritized["browser_coverage"]["states"].as_array().unwrap().iter().any(|s|
        s["canonical_url"].as_str().unwrap_or("").ends_with("/safe")), "{prioritized}");
    for opt_in in [false, true] {
        hits.lock().unwrap().clear();
        let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
            Some(token), None, None, Some(&serde_json::json!({
                "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl",
                "engine": "browser", "allow_state_changing": opt_in,
                "max_depth": 1, "max_pages": 20,
            }).to_string())).await;
        assert_eq!(code, 200, "{body}");
        let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
        while job["status"] == "running" {
            assert!(tokio::time::Instant::now() < deadline,
                "browser submitter crawl exceeded its deadline: {job}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
                Some(token), None, None, None).await;
            assert_eq!(code, 200, "{body}");
            job = serde_json::from_str(&body).unwrap();
        }
        assert_eq!(job["status"], "completed", "{job}");
        let paths = hits.lock().unwrap().clone();
        if !opt_in {
            assert_eq!(job["browser_forms_attempted"], 0, "{job}");
            assert!(!paths.iter().any(|line| line.starts_with("POST ")
                || line.contains("/api/shadow-")), "{paths:?}");
            continue;
        }
        assert_eq!(job["browser_forms_attempted"], 7, "{job}");
        for request in ["POST /submit HTTP/1.1|q=term&action=one",
            "POST /alternate HTTP/1.1|q=term&action=two",
            "POST /step-two HTTP/1.1|step=two",
            "POST /validation-submit HTTP/1.1|q=&action=bypass",
            "POST /form-novalidate HTTP/1.1|q=",
            "GET /api/shadow-one HTTP/1.1|", "GET /api/shadow-two HTTP/1.1|"] {
            assert_eq!(paths.iter().filter(|line| line == &&request.to_string()).count(), 1,
                "{request}: {paths:?}");
        }
        assert!(!paths.iter().any(|line| line.starts_with("POST /handler-base ")
            || line.contains("action=disabled") || line.contains("action=multipart")
            || line.contains("action=blocked")), "{paths:?}");
        let transitions = job["browser_coverage"]["transitions"].as_array().unwrap();
        for action in ["post-form:0:0", "post-form:0:1", "post-form:1", "post-form:2:0", "post-form:2:1",
            "post-form:3:0", "post-form:4"] {
            assert!(transitions.iter().any(|edge| edge["action"] == action), "{action}: {job}");
        }
    }
    node.shutdown();
    server.abort();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn browser_quickscan_follows_distinct_get_submitters_without_post_override() {
    use std::sync::{Arc, Mutex};
    use spidertron_proxy::wire::read_raw_http_request;
    use tokio::net::TcpListener;

    if !["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"]
        .iter().any(|path| std::path::Path::new(path).is_file()) { return; }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                seen.lock().unwrap().push(line.clone());
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let (status, kind, body) = if path == "/" {
                    ("200 OK", "text/html", r#"<html><body>
                        <form id="multi" action="/search" method="GET">
                          <input name="q" value="term">
                          <input type="hidden" id="elements"><input type="hidden" id="querySelector">
                          <input type="hidden" id="getClientRects"><input type="hidden" id="checkValidity">
                          <input type="hidden" id="requestSubmit"><input type="hidden" id="addEventListener">
                          <input type="hidden" id="method"><input type="hidden" id="action">
                          <button type="submit" name="mode" value="one">One</button>
                          <button type="submit" name="mode" value="two">Two</button>
                          <button type="submit" name="mode" value="alt" formaction="/alternate">Alt</button>
                          <button type="submit" name="mode" value="post" formmethod="POST">Post</button>
                          <button type="submit" value="shadow-one">Shadow one</button>
                          <button type="submit" value="shadow-two">Shadow two</button>
                          <button type="submit" value="disabled" disabled>Disabled</button>
                        </form>
                        <form id="override" action="/mutate" method="POST">
                          <input name="q" value="safe">
                          <button type="submit" name="go" value="safe" formmethod="GET" formaction="/safe">Safe</button>
                        </form>
                        <form id="validation-get" action="/validation-get" method="GET">
                          <input name="q" required value="">
                          <button type="submit" name="mode" value="bypass" formnovalidate>Bypass</button>
                          <button type="submit" name="mode" value="blocked">Blocked</button>
                        </form>
                        <script>
                        EventTarget.prototype.addEventListener.call(document.getElementById('multi'), 'submit', event => {
                          fetch('/api/' + event.submitter.value);
                        });
                        document.getElementById('override').addEventListener('submit', () => {
                          fetch('/api/safe-handler');
                        });
                        document.getElementById('validation-get').addEventListener('submit', event => {
                          fetch('/api/get-' + event.submitter.value);
                        });
                        </script></body></html>"#)
                } else if path.starts_with("/api/") {
                    ("200 OK", "application/json", "{}")
                } else if path.starts_with("/search?") || path.starts_with("/alternate?")
                    || path.starts_with("/safe?") || path.starts_with("/validation-get?") {
                    ("200 OK", "text/html", "<html>result</html>")
                } else { ("404 Not Found", "text/plain", "missing") };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "get-submitters-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "get-submitters-test".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
        Some(token), None, None, Some(&serde_json::json!({
            "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl",
            "engine": "browser", "max_depth": 1, "max_pages": 32,
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = job["id"].as_str().unwrap().to_string();
    for _ in 0..600 {
        if job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(job["status"], "completed", "{job}");
    assert_eq!(job["browser_get_forms_submitted"], 7, "{job}");
    let paths = hits.lock().unwrap().clone();
    for path in ["/search?q=term&mode=one", "/search?q=term&mode=two",
        "/alternate?q=term&mode=alt", "/safe?q=safe&go=safe", "/search?q=term",
        "/api/one", "/api/two", "/api/alt", "/api/shadow-one", "/api/shadow-two",
        "/api/safe-handler", "/api/get-bypass"] {
        assert_eq!(paths.iter().filter(|line| line == &&format!("GET {path} HTTP/1.1")).count(), 1,
            "{path}: {paths:?}");
    }
    assert!(!paths.iter().any(|line| line.contains("/mutate") || line.contains("/api/post")
        || line.contains("/api/disabled") || line.contains("/api/get-blocked")), "{paths:?}");
    let transitions = job["browser_coverage"]["transitions"].as_array().unwrap();
    for action in ["get-form:0:0", "get-form:0:1", "get-form:0:2",
        "get-form:0:4", "get-form:0:5", "get-form:1:0", "get-form:2:0"] {
        assert!(transitions.iter().any(|edge| edge["action"] == action), "{action}: {job}");
    }
    node.shutdown();
    server.abort();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn browser_quickscan_revisits_form_after_a_handler_reveals_it() {
    use std::sync::{Arc, Mutex};
    use spidertron_proxy::wire::read_raw_http_request;
    use tokio::net::TcpListener;

    if !["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"]
        .iter().any(|path| std::path::Path::new(path).is_file()) { return; }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let path = String::from_utf8_lossy(&raw).lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                seen.lock().unwrap().push(path.clone());
                let (status, kind, body) = if path == "/" {
                    ("200 OK", "text/html", r#"<html><body>
                        <form id="second" action="/step-two" method="GET" style="display:none"><input name="step" value="two"></form>
                        <form id="first" action="/step-one" method="GET"><input name="step" value="one"></form>
                        <script>
                        document.getElementById('first').addEventListener('submit', () => {
                            document.getElementById('second').style.display = 'block';
                        });
                        document.getElementById('second').addEventListener('submit', () => {
                            fetch('/' + 'api/second');
                        });
                        </script></body></html>"#)
                } else if path == "/api/second" {
                    ("200 OK", "application/json", "{\"second\":true}")
                } else if path.starts_with("/step-") {
                    ("200 OK", "text/html", "<html>form action</html>")
                } else { ("404 Not Found", "text/plain", "missing") };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "reveal-form-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "reveal-form-test".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
        Some(token), None, None, Some(&serde_json::json!({
            "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl",
            "engine": "browser", "max_depth": 1, "max_pages": 24,
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = job["id"].as_str().unwrap().to_string();
    for _ in 0..600 {
        if job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(job["status"], "completed", "{job}");
    assert_eq!(job["browser_get_forms_submitted"], 2, "{job}");
    let paths = hits.lock().unwrap().clone();
    assert_eq!(paths.iter().filter(|path| *path == "/api/second").count(), 1, "{paths:?}");
    let transitions = job["browser_coverage"]["transitions"].as_array().unwrap();
    assert!(transitions.iter().any(|edge| edge["action"] == "get-form:1"), "{job}");
    assert!(transitions.iter().any(|edge| edge["action"] == "get-form:0"), "{job}");
    node.shutdown();
    server.abort();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn browser_quickscan_discovers_rendered_spa_routes_and_confines_requests() {
    use std::sync::{Arc, Mutex};
    use spidertron_proxy::wire::read_raw_http_request;
    use tokio::net::TcpListener;

    if !["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"]
        .iter().any(|path| std::path::Path::new(path).is_file()) { return; }
    let outside = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let outside_port = outside.local_addr().unwrap().port();
    let outside_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let outside_count = Arc::clone(&outside_hits);
    let outside_task = tokio::spawn(async move {
        while let Ok((_, _)) = outside.accept().await {
            outside_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let server_hits = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = target.accept().await {
            let hits = Arc::clone(&server_hits);
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                let form_body = find_header_end(&raw).map(|(_, offset, _)|
                    String::from_utf8_lossy(&raw[offset..]).to_string()).unwrap_or_default();
                hits.lock().unwrap().push(line.clone());
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let (status, kind, body) = match path {
                    "/" => ("200 OK", "text/html", format!(r#"<html><body>
                        <a href="/volatile?nonce=one">Volatile one</a>
                        <a href="/volatile?nonce=two">Volatile two</a>
                        <button role="tab" aria-selected="true">Overview</button>
                        <button role="tab" aria-selected="false" id="details">Details</button>
                        <button role="tab" aria-selected="false" disabled id="disabled">Disabled</button>
                        <button id="generic">Generic action</button>
                        <script>
                        function addForm(action, method, type, value) {{
                            const form = document.createElement('form');
                            form.action = action; form.method = method;
                            const input = document.createElement('input');
                            input.name = 'q'; input.type = type; input.value = value;
                            form.appendChild(input); document.body.appendChild(form);
                            return form;
                        }}
                        addForm('/search', 'GET', 'text', 'root').addEventListener('submit', () => {{
                            fetch('/api/form-handler?q=root');
                            fetch('/handler-mutate', {{method:'POST', body:'change=1'}});
                            const link = document.createElement('a');
                            link.href = '/' + 'handler-only'; link.textContent = 'Handler route';
                            document.body.appendChild(link);
                            addForm('/second-step', 'GET', 'text', 'second').addEventListener('submit', () => {{
                                fetch('/api/multi-step');
                                const stepLink = document.createElement('a');
                                stepLink.href = '/' + 'multi-step-only'; stepLink.textContent = 'Second-step route';
                                document.body.appendChild(stepLink);
                            }});
                        }});
                        const postForm = addForm('/mutate', 'POST', 'text', 'unsafe');
                        postForm.addEventListener('submit', () => {{
                            fetch('/mutate', {{method:'POST',
                                headers:{{'Content-Type':'application/x-www-form-urlencoded'}},
                                body:new URLSearchParams(new FormData(postForm)).toString()}});
                            fetch('/api/post-handler');
                            const link = document.createElement('a');
                            link.href = '/' + 'post-handler-only'; link.textContent = 'POST handler route';
                            document.body.appendChild(link);
                        }});
                        addForm('/secret-submit', 'POST', 'password', 'secret');
                        addForm('/upload-form', 'POST', 'file', '');
                        addForm('http://127.0.0.1:{outside_port}/leak-form', 'POST', 'text', 'leak');
                        addForm('http://127.0.0.1:{outside_port}/leak-get', 'GET', 'text', 'leak')
                            .addEventListener('submit', () => fetch('/api/leak-get-handler'));
                        addForm('/password-search', 'GET', 'password', 'secret');
                        document.getElementById('details').addEventListener('click', () => {{
                            fetch('/api/tab-items');
                            const link = document.createElement('a');
                            link.href = '/tab-only'; link.textContent = 'Tab route';
                            document.body.appendChild(link);
                            addForm('/search', 'GET', 'text', 'tab').addEventListener('submit', () => {{
                                fetch('/api/tab-form-handler?q=tab');
                                const link = document.createElement('a');
                                link.href = '/' + 'tab-handler-only'; link.textContent = 'Tab handler route';
                                document.body.appendChild(link);
                            }});
                            addForm('/mutate-tab', 'POST', 'text', 'tab');
                        }});
                        document.getElementById('disabled').addEventListener('click', () => fetch('/never-disabled'));
                        document.getElementById('generic').addEventListener('click', () => fetch('/never-generic'));
                        setTimeout(() => {{
                            fetch('/api/items');
                            fetch('/unsafe', {{method:'POST', body:'change=1'}});
                            fetch('/upload', {{method:'POST', headers:{{'Content-Type':'application/octet-stream'}}, body:new Uint8Array([0,255])}});
                            fetch('http://127.0.0.1:{outside_port}/leak');
                            document.body.insertAdjacentHTML('beforeend', '<a href="/js-only">SPA route</a>');
                        }}, 20);
                    </script></body></html>"#)),
                    "/js-only" => ("200 OK", "text/html", "<html><body>rendered route</body></html>".into()),
                    "/tab-only" => ("200 OK", "text/html", "<html><body>tab route</body></html>".into()),
                    "/handler-only" | "/tab-handler-only" | "/post-handler-only" =>
                        ("200 OK", "text/html", "<html><body>submit handler route</body></html>".into()),
                    "/multi-step-only" => ("200 OK", "text/html", "<html><body>second step</body></html>".into()),
                    "/api/items" => ("200 OK", "application/json", "{\"items\":[]}".into()),
                    "/api/form-handler?q=root" | "/api/tab-form-handler?q=tab" => ("200 OK", "application/json", "{\"handler\":true}".into()),
                    "/api/multi-step" => ("200 OK", "application/json", "{\"second_step\":true}".into()),
                    "/api/post-handler" => ("200 OK", "application/json", "{\"post_handler\":true}".into()),
                    "/api/tab-items" => ("200 OK", "application/json", "{\"items\":[1]}".into()),
                    "/search?q=root" | "/search?q=tab" | "/second-step?q=second" => ("200 OK", "text/html", "<html><body>search</body></html>".into()),
                    "/mutate" | "/mutate-tab" => ("200 OK", "text/html", format!("<html>{form_body}</html>")),
                    "/handler-mutate" => ("200 OK", "text/plain", "changed".into()),
                    "/volatile?nonce=one" => ("200 OK", "text/html", "<html><body>Same view 1700000000000</body></html>".into()),
                    "/volatile?nonce=two" => ("200 OK", "text/html", "<html><body>Same view 1800000000000</body></html>".into()),
                    _ => ("404 Not Found", "text/plain", "missing".into()),
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "browser-quickscan-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "browser-quickscan".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let request = format!(r#"{{"target":"http://127.0.0.1:{target_port}/","mode":"crawl","engine":"browser","max_depth":1,"max_pages":40}}"#);
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"), Some(token), None, None, Some(&request)).await;
    assert_eq!(code, 200, "{body}");
    let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = job["id"].as_str().unwrap().to_string();
    for _ in 0..600 {
        if job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"), Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(job["status"], "completed", "{job}");
    assert_eq!(job["engine"], "browser");
    assert_eq!(job["depth_reached"], 1, "{job}");
    assert!(job["pages_by_depth"][0].as_u64().unwrap() >= 1, "{job}");
    assert!(job["pages_by_depth"][1].as_u64().unwrap() >= 1, "{job}");
    for (depth, count) in job["pages_by_depth"].as_array().unwrap().iter().enumerate() {
        let samples = job["page_samples_by_depth"][depth].as_array().unwrap();
        assert_eq!(samples.len(), count.as_u64().unwrap().min(8) as usize);
        for sample in samples {
            let detail = node.runtime.store.get_exchange(&pid, sample["exchange_id"].as_str().unwrap()).unwrap().unwrap();
            assert_eq!(sample["sequence_num"].as_i64(), Some(detail.summary.sequence_num));
            assert!(!detail.resp_raw.is_empty());
        }
    }
    assert!(job["browser_requests_sent"].as_u64().unwrap() >= 3, "{job}");
    assert_eq!(job["browser_tabs_activated"], 1, "{job}");
    assert_eq!(job["browser_get_forms_submitted"], 3, "{job}");
    let graph = &job["browser_coverage"];
    let states = graph["states"].as_array().unwrap();
    let root_url = format!("http://127.0.0.1:{target_port}/");
    assert_eq!(states.iter().filter(|state| state["url_samples"].as_array().unwrap()
        .iter().any(|sample| sample == &root_url)).count(), 5, "{graph}");
    let volatile_states: Vec<_> = states.iter().filter(|state|
        state["canonical_url"].as_str().unwrap_or("").ends_with("/volatile?nonce")).collect();
    assert_eq!(volatile_states.len(), 1, "{graph}");
    assert_eq!(volatile_states[0]["observations"], 2, "{graph}");
    assert_eq!(volatile_states[0]["url_samples"].as_array().unwrap().len(), 2, "{graph}");
    assert_eq!(volatile_states[0]["dom_sha256_samples"].as_array().unwrap().len(), 2, "{graph}");
    assert!(graph["transitions"].as_array().unwrap().iter().any(|edge|
        edge["action"] == "tab:1" && edge["from_state_id"] != edge["to_state_id"]), "{graph}");
    let root_form_edge = graph["transitions"].as_array().unwrap().iter().find(|edge|
        edge["action"] == "get-form:0" && edge["from_state_id"] != edge["to_state_id"])
        .unwrap_or_else(|| panic!("missing root form transition: {graph}"));
    let handler_state = &root_form_edge["to_state_id"];
    assert!(graph["transitions"].as_array().unwrap().iter().any(|edge|
        edge["action"] == "navigate" && &edge["from_state_id"] == handler_state
            && edge["url_samples"].as_array().unwrap().iter().any(|sample|
                sample.as_str().unwrap_or("").ends_with("/handler-only"))), "{graph}");
    assert!(graph["transitions"].as_array().unwrap().iter().any(|edge|
        edge["action"] == "get-form:7" && &edge["from_state_id"] == handler_state), "{graph}");
    assert!(job["browser_requests_blocked"].as_u64().unwrap() >= 2, "{job}");
    let target_hits = hits.lock().unwrap().clone();
    assert!(target_hits.iter().any(|line| line.contains("GET /js-only ")), "{target_hits:?}");
    assert!(target_hits.iter().any(|line| line.contains("GET /api/items ")), "{target_hits:?}");
    assert!(target_hits.iter().any(|line| line.contains("GET /api/tab-items ")), "{target_hits:?}");
    assert!(target_hits.iter().any(|line| line.contains("GET /tab-only ")), "{target_hits:?}");
    assert!(target_hits.iter().any(|line| line.contains("GET /api/form-handler?q=root ")), "{target_hits:?}");
    assert!(target_hits.iter().any(|line| line.contains("GET /api/multi-step ")), "{target_hits:?}");
    assert!(target_hits.iter().any(|line| line.contains("GET /multi-step-only ")), "{target_hits:?}");
    assert_eq!(target_hits.iter().filter(|line| line.contains("GET /second-step?q=second ")).count(), 1,
        "newly revealed GET form must be crawled once: {target_hits:?}");
    assert!(target_hits.iter().any(|line| line.contains("GET /api/tab-form-handler?q=tab ")), "{target_hits:?}");
    assert!(target_hits.iter().any(|line| line.contains("GET /handler-only ")), "{target_hits:?}");
    assert!(target_hits.iter().any(|line| line.contains("GET /tab-handler-only ")), "{target_hits:?}");
    assert!(target_hits.iter().any(|line| line.contains("GET /search?q=root ")), "{target_hits:?}");
    assert!(target_hits.iter().any(|line| line.contains("GET /search?q=tab ")), "{target_hits:?}");
    assert_eq!(target_hits.iter().filter(|line| line.contains("GET /search?q=root ")).count(), 1,
        "GET form must be crawled once through the queue, without native navigation: {target_hits:?}");
    assert_eq!(target_hits.iter().filter(|line| line.contains("GET /search?q=tab ")).count(), 1,
        "tab GET form must be crawled once through the queue: {target_hits:?}");
    assert!(target_hits.iter().any(|line| line.contains("GET /volatile?nonce=one ")), "{target_hits:?}");
    assert!(target_hits.iter().any(|line| line.contains("GET /volatile?nonce=two ")), "{target_hits:?}");
    assert!(!target_hits.iter().any(|line| line.contains("/mutate ")), "{target_hits:?}");
    assert!(!target_hits.iter().any(|line| line.contains("GET /api/post-handler ")
        || line.contains("GET /post-handler-only ")), "{target_hits:?}");
    assert!(!target_hits.iter().any(|line| line.contains("/mutate-tab ")), "{target_hits:?}");
    assert!(!target_hits.iter().any(|line| line.contains("/secret-submit ")), "{target_hits:?}");
    assert!(!target_hits.iter().any(|line| line.contains("/upload-form ")), "{target_hits:?}");
    assert!(!target_hits.iter().any(|line| line.contains("/password-search ")), "{target_hits:?}");
    assert!(!target_hits.iter().any(|line| line.contains("GET /never-disabled ")), "{target_hits:?}");
    assert!(!target_hits.iter().any(|line| line.contains("GET /never-generic ")), "{target_hits:?}");
    assert!(!target_hits.iter().any(|line| line.contains("GET /api/leak-get-handler ")), "{target_hits:?}");
    assert!(!target_hits.iter().any(|line| line.contains("POST /unsafe ")), "{target_hits:?}");
    assert!(!target_hits.iter().any(|line| line.contains("POST /handler-mutate ")), "{target_hits:?}");
    assert_eq!(outside_hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges?source=crawler&limit=100"), Some(token), None, None, None).await;
    assert_eq!(code, 200);
    let exchanges: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert!(exchanges.iter().any(|entry| entry["path"] == "/js-only"), "{exchanges:?}");
    assert!(exchanges.iter().any(|entry| entry["path"] == "/api/items"), "{exchanges:?}");
    assert!(exchanges.iter().any(|entry| entry["path"] == "/api/form-handler" && entry["query"] == "q=root"), "{exchanges:?}");
    assert!(exchanges.iter().any(|entry| entry["path"] == "/volatile" && entry["query"] == "nonce=one"), "{exchanges:?}");
    assert!(exchanges.iter().any(|entry| entry["path"] == "/volatile" && entry["query"] == "nonce=two"), "{exchanges:?}");

    hits.lock().unwrap().clear();
    let opted_in = format!(r#"{{"target":"http://127.0.0.1:{target_port}/","mode":"crawl_and_audit","engine":"browser","allow_state_changing":true,"audit_level":"basic_active","max_depth":1,"max_pages":40}}"#);
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"), Some(token), None, None, Some(&opted_in)).await;
    assert_eq!(code, 200, "{body}");
    let mut opted_job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let opted_id = opted_job["id"].as_str().unwrap().to_string();
    for _ in 0..600 {
        if opted_job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{opted_id}"), Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        opted_job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(opted_job["status"], "completed", "{opted_job}");
    assert_eq!(opted_job["browser_forms_attempted"], 2, "{opted_job}");
    let opted_graph = &opted_job["browser_coverage"];
    let post_edge = opted_graph["transitions"].as_array().unwrap().iter().find(|edge|
        edge["action"] == "post-form:1" && edge["from_state_id"] != edge["to_state_id"])
        .unwrap_or_else(|| panic!("missing POST submit handler transition: {opted_graph}"));
    assert!(opted_graph["transitions"].as_array().unwrap().iter().any(|edge|
        edge["action"] == "navigate" && edge["from_state_id"] == post_edge["to_state_id"]
            && edge["url_samples"].as_array().unwrap().iter().any(|sample|
                sample.as_str().unwrap_or("").ends_with("/post-handler-only"))), "{opted_graph}");
    assert!(hits.lock().unwrap().iter().any(|line| line.contains("POST /unsafe ")), "opted-in browser POST was not sent: {opted_job}");
    assert!(hits.lock().unwrap().iter().any(|line| line.contains("GET /api/post-handler ")),
        "POST submit handler API call missing: {opted_job}");
    assert!(hits.lock().unwrap().iter().any(|line| line.contains("GET /post-handler-only ")),
        "POST submit handler route not crawled: {opted_job}");
    assert_eq!(hits.lock().unwrap().iter().filter(|line| line.contains("POST /handler-mutate ")).count(), 1,
        "submit-handler mutation must require opt-in: {opted_job}");
    assert_eq!(hits.lock().unwrap().iter().filter(|line| line.contains("POST /mutate ")).count(), 4, "root form should be sent once then audited with three probes: {opted_job}");
    assert_eq!(hits.lock().unwrap().iter().filter(|line| line.contains("POST /mutate-tab ")).count(), 4, "tab form should be sent once then audited with three probes: {opted_job}");
    assert!(opted_job["audit_check_coverage"].as_array().unwrap().iter().any(|check|
        check["insertion_point"] == "form:q" && check["finding_ids"].as_array().is_some_and(|ids| !ids.is_empty())), "{opted_job}");
    let (crawl_code, crawl_body) = http_call(node.api_addr, "GET",
        &format!("/api/projects/{pid}/exchanges?source=crawler&limit=100"),
        Some(token), None, None, None).await;
    assert_eq!(crawl_code, 200, "{crawl_body}");
    let crawler: Vec<serde_json::Value> = serde_json::from_str(&crawl_body).unwrap();
    let form_exchange = crawler.iter().find(|entry|
        entry["method"] == "POST" && entry["path"] == "/mutate").unwrap();
    let form_id = form_exchange["id"].as_str().unwrap();
    let (detail_code, detail_body) = http_call(node.api_addr, "GET",
        &format!("/api/projects/{pid}/exchanges/{form_id}"),
        Some(token), None, None, None).await;
    assert_eq!(detail_code, 200, "{detail_body}");
    let detail: serde_json::Value = serde_json::from_str(&detail_body).unwrap();
    use base64::Engine;
    let form_raw = base64::engine::general_purpose::STANDARD
        .decode(detail["req_raw_base64"].as_str().unwrap()).unwrap();
    let (_, body_offset, _) = find_header_end(&form_raw).unwrap();
    assert_eq!(&form_raw[body_offset..], b"q=unsafe");
    assert!(form_raw.starts_with(b"POST /mutate HTTP/1.1\r\n"));
    assert!(opted_job["audit_check_coverage"].as_array().unwrap().iter().any(|check|
        check["baseline_exchange_id"] == form_id && check["insertion_point"] == "form:q"
            && check["finding_ids"].as_array().is_some_and(|ids| !ids.is_empty())));
    assert!(!hits.lock().unwrap().iter().any(|line| line.contains("/secret-submit ") || line.contains("/upload-form ")));
    assert!(!hits.lock().unwrap().iter().any(|line| line.contains("POST /upload ")), "opaque browser body must not be re-encoded");
    assert_eq!(outside_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    hits.lock().unwrap().clear();
    let no_depth = format!(r#"{{"target":"http://127.0.0.1:{target_port}/","mode":"crawl","engine":"browser","max_depth":0,"max_pages":1}}"#);
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"), Some(token), None, None, Some(&no_depth)).await;
    assert_eq!(code, 200, "{body}");
    let mut shallow_job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let shallow_id = shallow_job["id"].as_str().unwrap().to_string();
    for _ in 0..600 {
        if shallow_job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{shallow_id}"), Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        shallow_job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(shallow_job["status"], "completed", "{shallow_job}");
    assert_eq!(shallow_job["depth_reached"], 0, "{shallow_job}");
    assert_eq!(shallow_job["pages_by_depth"], serde_json::json!([1]), "{shallow_job}");
    assert_eq!(shallow_job["browser_tabs_activated"], 0, "{shallow_job}");
    assert_eq!(shallow_job["browser_get_forms_submitted"], 0, "{shallow_job}");
    assert_eq!(shallow_job["browser_forms_attempted"], 0, "{shallow_job}");
    assert_eq!(shallow_job["browser_coverage"]["states"].as_array().unwrap().len(), 1, "{shallow_job}");
    assert!(!hits.lock().unwrap().iter().any(|line| line.contains("GET /api/tab-items ")));
    assert!(!hits.lock().unwrap().iter().any(|line| line.contains("GET /api/form-handler?")));
    assert!(!hits.lock().unwrap().iter().any(|line| line.contains("GET /api/multi-step ")));
    assert!(!hits.lock().unwrap().iter().any(|line| line.contains("GET /search?")));
    node.shutdown();
    server.abort();
    outside_task.abort();
}

#[tokio::test]
async fn quickscan_follows_www_redirect_within_single_domain() {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let server_handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = target_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut request = [0u8; 2048];
                let size = socket.read(&mut request).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..size]);
                let path = request.lines().next().and_then(|line| line.split_whitespace().nth(1));
                let host = request
                    .lines()
                    .find_map(|line| line.strip_prefix("Host: "))
                    .unwrap_or("");
                let (status, extra, body) = if host.starts_with("site.test:") {
                    ("301 Moved Permanently", format!("Location: http://www.site.test:{target_port}/\r\n"), "")
                } else if path == Some("/") {
                    ("200 OK", String::new(), "<html><a href=\"/deep\">Deep</a><a href=\"http://other.test/escape\">Other</a></html>")
                } else if path == Some("/deep") {
                    ("200 OK", String::new(), "<html>Reached</html>")
                } else {
                    ("404 Not Found", String::new(), "")
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });

    let token = "www-redirect-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "www-redirect".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let (route_code, route_body) = http_call(
        node.api_addr,
        "PUT",
        &format!("/api/projects/{pid}/routing"),
        Some(token),
        None,
        None,
        Some(r#"{"dns_overrides":[{"host_pattern":"site.test","connect_ip":"127.0.0.1","enabled":true},{"host_pattern":"www.site.test","connect_ip":"127.0.0.1","enabled":true},{"host_pattern":"other.test","connect_ip":"127.0.0.1","enabled":true}]}"#),
    )
    .await;
    assert_eq!(route_code, 200, "{route_body}");
    let (scope_code, _) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/scope"),
        Some(token),
        None,
        None,
        Some(r#"{"rule_type":"include","host_pattern":"other.test","enabled":true}"#),
    )
    .await;
    assert_eq!(scope_code, 200);

    let (start_code, start_body) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/quickscan"),
        Some(token),
        None,
        None,
        Some(&format!(r#"{{"target":"http://site.test:{target_port}/","max_pages":24,"max_depth":3}}"#)),
    )
    .await;
    assert_eq!(start_code, 200, "{start_body}");
    let started: serde_json::Value = serde_json::from_str(&start_body).unwrap();
    let job_id = started["id"].as_str().unwrap().to_string();
    let mut job = started;
    for _ in 0..100 {
        if job["status"] != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let (code, body) = http_call(
            node.api_addr,
            "GET",
            &format!("/api/projects/{pid}/quickscan/{job_id}"),
            Some(token),
            None,
            None,
            None,
        )
        .await;
        assert_eq!(code, 200);
        job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(job["status"], "completed", "{job}");
    let (code, body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/exchanges?source=crawler&limit=100"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(code, 200);
    let exchanges: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert!(exchanges.iter().any(|ex| ex["host"] == "www.site.test" && ex["path"] == "/deep"), "{exchanges:?}");
    assert!(!exchanges.iter().any(|ex| ex["host"] == "other.test"), "{exchanges:?}");
    node.shutdown();
    server_handle.abort();
}

#[tokio::test]
async fn quickscan_modes_and_request_rate_are_observable() {
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let timestamps = Arc::new(Mutex::new(Vec::new()));
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let times = Arc::clone(&timestamps);
    let target = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = target_listener.accept().await else {
                break;
            };
            let times = Arc::clone(&times);
            tokio::spawn(async move {
                let mut request = [0u8; 2048];
                let _ = socket.read(&mut request).await;
                times.lock().unwrap().push(tokio::time::Instant::now());
                let body = "<html><body>Local fixture</body></html>";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });

    let token = "quickscan-modes-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "quickscan-modes".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();

    async fn run_job(
        addr: std::net::SocketAddr,
        pid: &str,
        token: &str,
        body: &str,
    ) -> serde_json::Value {
        let (code, response) = http_call(
            addr,
            "POST",
            &format!("/api/projects/{pid}/quickscan"),
            Some(token),
            None,
            None,
            Some(body),
        )
        .await;
        assert_eq!(code, 200, "{response}");
        let mut job: serde_json::Value = serde_json::from_str(&response).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..100 {
            if job["status"] != "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, response) = http_call(
                addr,
                "GET",
                &format!("/api/projects/{pid}/quickscan/{id}"),
                Some(token),
                None,
                None,
                None,
            )
            .await;
            assert_eq!(code, 200);
            job = serde_json::from_str(&response).unwrap();
        }
        assert_eq!(job["status"], "completed", "{job}");
        job
    }

    let (invalid_code, invalid_body) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/quickscan"),
        Some(token),
        None,
        None,
        Some(&format!(r#"{{"target":"http://127.0.0.1:{target_port}/","requests_per_second":0}}"#)),
    )
    .await;
    assert_eq!(invalid_code, 400, "{invalid_body}");

    let crawl_only = run_job(
        node.api_addr,
        &pid,
        token,
        &format!(r#"{{"target":"http://127.0.0.1:{target_port}/","max_pages":1,"max_depth":0,"mode":"crawl"}}"#),
    ).await;
    assert_eq!(crawl_only["findings_count"], 0);
    assert_eq!(crawl_only["audit_requests_sent"], 0);
    let (code, findings_body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/findings"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(serde_json::from_str::<Vec<serde_json::Value>>(&findings_body).unwrap().len(), 0);

    timestamps.lock().unwrap().clear();
    let audited = run_job(
        node.api_addr,
        &pid,
        token,
        &format!(r#"{{"target":"http://127.0.0.1:{target_port}/","max_pages":1,"max_depth":0,"mode":"crawl_and_audit","audit_level":"basic_active","requests_per_second":10}}"#),
    ).await;
    assert_eq!(audited["audit_requests_sent"], 3);
    assert!(audited["findings_count"].as_u64().unwrap() > 0);
    let times = timestamps.lock().unwrap();
    assert_eq!(times.len(), 4);
    // The initial TCP connect can make the seed arrive late relative to its
    // rate reservation. Measure the three audit probes after that startup hop.
    assert!(times[3].duration_since(times[1]).as_millis() >= 160,
        "audit probe spacing: {times:?}");

    node.shutdown();
    target.abort();
}

#[tokio::test]
async fn quickscan_audit_request_budget_covers_large_synthetic_sitemap_and_selected_host() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = listener.local_addr().unwrap().port();
    let links = (0..8).map(|n| format!("<a href='/item/{n}?q=seed'>item</a>"))
        .collect::<String>();
    let root_body = format!("<html><body>{links}</body></html>");
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let root_body = root_body.clone();
            tokio::spawn(async move {
                let mut raw = [0u8; 4096];
                let n = socket.read(&mut raw).await.unwrap_or(0);
                if n == 0 { return; }
                let request = String::from_utf8_lossy(&raw[..n]);
                let path = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");
                let (status, content_type, body) = if path == "/" || path.starts_with("/?") {
                    ("200 OK", "text/html", root_body.as_str())
                } else if path.starts_with("/item/") {
                    ("200 OK", "text/plain", "stable")
                } else {
                    ("404 Not Found", "text/plain", "missing")
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "audit-budget-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "audit-budget".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let target = format!("http://127.0.0.1:{target_port}/");

    async fn wait_job(addr: std::net::SocketAddr, pid: &str, token: &str, route: &str,
        request: &serde_json::Value) -> serde_json::Value {
        let (code, body) = http_call(addr, "POST", &format!("/api/projects/{pid}/{route}"),
            Some(token), None, None, Some(&request.to_string())).await;
        assert_eq!(code, 200, "{body}");
        let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..2500 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let (code, body) = http_call(addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
                Some(token), None, None, None).await;
            assert_eq!(code, 200, "{body}");
            job = serde_json::from_str(&body).unwrap();
        }
        assert_ne!(job["status"], "running",
            "job {id} still running: phase={}, pages={}, audit_requests={}",
            job["phase"], job["pages_crawled"], job["audit_requests_sent"]);
        job
    }

    for invalid in [0, 5001] {
        let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
            Some(token), None, None,
            Some(&serde_json::json!({"target": target, "max_audit_requests": invalid}).to_string())).await;
        assert_eq!(code, 400, "{body}");
        assert!(body.contains("max_audit_requests"));
    }

    let request = serde_json::json!({
        "target": target, "mode": "crawl_and_audit", "audit_level": "extended_active",
        "max_depth": 1, "max_pages": 30, "max_audit_requests": 120,
        "requests_per_second": 100.0,
    });
    let full = wait_job(node.api_addr, &pid, token, "quickscan", &request).await;
    assert_eq!(full["status"], "completed", "{full}");
    assert_eq!(full["max_audit_requests"], 120);
    assert_eq!(full["audit_requests_sent"], 93, "{full}");
    assert_eq!(full["audit_check_coverage"].as_array().unwrap().len(), 108);

    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    let host_id = tree["roots"][0]["id"].as_str().unwrap();
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/sitemap/audit"),
        Some(token), None, None,
        Some(&serde_json::json!({"node_id": host_id, "audit_level": "extended_active",
            "max_audit_requests": 0}).to_string())).await;
    assert_eq!(code, 400, "{body}");
    assert!(body.contains("max_audit_requests"));
    let selected = wait_job(node.api_addr, &pid, token, "sitemap/audit",
        &serde_json::json!({"node_id": host_id, "audit_level": "extended_active",
            "max_audit_requests": 120, "requests_per_second": 100.0})).await;
    assert_eq!(selected["status"], "completed", "{selected}");
    assert_eq!(selected["max_audit_requests"], 120);
    assert_eq!(selected["audit_requests_sent"], 93, "{selected}");

    let capped = wait_job(node.api_addr, &pid, token, "quickscan",
        &serde_json::json!({"target": target, "mode": "crawl_and_audit",
            "audit_level": "extended_active", "max_depth": 1, "max_pages": 30,
            "max_audit_requests": 60, "requests_per_second": 100.0})).await;
    assert_eq!(capped["status"], "incomplete", "{capped}");
    assert_eq!(capped["audit_requests_sent"], 60, "{capped}");
    assert!(capped["error_text"].as_str().unwrap().contains("audit request limit of 60 reached"));

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if ["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"]
        .iter().any(|path| std::path::Path::new(path).is_file()) {
        let browser = wait_job(node.api_addr, &pid, token, "quickscan",
            &serde_json::json!({"target": target, "mode": "crawl_and_audit",
                "engine": "browser", "audit_level": "extended_active", "max_depth": 1,
                "max_pages": 30, "max_audit_requests": 120,
                "requests_per_second": 100.0})).await;
        assert_eq!(browser["status"], "completed", "{browser}");
        assert_eq!(browser["max_audit_requests"], 120);
        assert_eq!(browser["audit_requests_sent"], 93, "{browser}");
        assert!(browser["browser_requests_sent"].as_u64().unwrap() >= 9);
    }

    node.shutdown();
    server.abort();
}

#[tokio::test]
async fn extended_active_level_runs_from_quickscan_and_selected_sitemap_audit() {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = target.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 { return; }
                let request = String::from_utf8_lossy(&buf[..n]);
                let path = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");
                let vulnerable = path.starts_with("/vulnerable");
                let true_predicate = path.contains("%271%27=%271") || path.contains("%272%27=%272");
                let origin = request.lines().filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("origin"))
                    .map(|(_, value)| value.trim()).unwrap_or("");
                let (content_type, body, extra_headers) = if path.starts_with("/numeric-") {
                    let value = path.split_once("id=").map(|(_, value)| value.split('&').next().unwrap_or(""))
                        .unwrap_or("");
                    let predicate = value.split_once("%20AND%20")
                        .and_then(|(_, expression)| expression.split_once('='))
                        .and_then(|(left, right)| Some(left.parse::<u32>().ok()? == right.parse::<u32>().ok()?));
                    let selected = if path.starts_with("/numeric-vulnerable") {
                        predicate.unwrap_or(value == "1")
                    } else { value == "1" };
                    ("text/plain", if selected { "alpha" } else { "none" }.to_string(), String::new())
                } else if path.starts_with("/command-") {
                    let rendered = path.split_once("%3Bprintf%20")
                        .and_then(|(_, rest)| rest.split_once("%24%28%28"))
                        .and_then(|(prefix, rest)| rest.split_once("%29%29")
                            .and_then(|(expression, suffix)| expression.split_once("%2A")
                                .and_then(|(left, right)| Some(format!("{prefix}{}{suffix}",
                                    left.parse::<u32>().ok()? * right.parse::<u32>().ok()?))))) ;
                    let body = if path.starts_with("/command-vulnerable") {
                        rendered.unwrap_or_else(|| "ready".into())
                    } else { "ready".into() };
                    ("text/plain", body, String::new())
                } else if path.starts_with("/template-") {
                    let value = path.split_once("q=").map(|(_, value)| value.split('&').next().unwrap_or(""))
                        .unwrap_or("");
                    let rendered = value.split_once("%7B%7B")
                        .and_then(|(prefix, rest)| rest.split_once("%7D%7D")
                            .map(|(expression, suffix)| (prefix, expression, suffix)))
                        .and_then(|(prefix, expression, suffix)| expression.split_once("%2A")
                            .and_then(|(left, right)| Some((prefix, left.parse::<u32>().ok()? * right.parse::<u32>().ok()?, suffix))))
                        .map(|(prefix, product, suffix)| format!("{prefix}{product}{suffix}"));
                    let body = if path.starts_with("/template-vulnerable") {
                        rendered.unwrap_or_else(|| "baseline".into())
                    } else { value.to_string() };
                    ("text/html", body, String::new())
                } else if path.starts_with("/redirect-") {
                    let destination = path.split_once("next=").map(|(_, value)| value).unwrap_or("");
                    let location = if path.starts_with("/redirect-vulnerable")
                        && destination.starts_with("https://spdr-")
                        && destination.ends_with(".invalid/landing") {
                        destination
                    } else { "/home" };
                    ("text/html", "redirect".to_string(), format!("Location: {location}\r\n"))
                } else if path.starts_with("/cors-") {
                    let headers = if path.starts_with("/cors-vulnerable") && !origin.is_empty() {
                        format!("Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n")
                    } else { String::new() };
                    ("text/html", "<html>account view</html>".to_string(), headers)
                } else if path.starts_with("/files-") {
                    if path.starts_with("/files-windows-vulnerable") && path.to_ascii_lowercase().contains("windows%5cwin.ini") {
                        ("text/plain", "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n".to_string(), String::new())
                    } else if path.starts_with("/files-vulnerable") && path.to_ascii_lowercase().contains("etc%2fpasswd") {
                        ("text/plain", "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n".to_string(), String::new())
                    } else if path.contains("%2e%2e%2f") {
                        ("text/plain", "missing or denied".to_string(), String::new())
                    } else {
                        ("text/plain", "readme contents".to_string(), String::new())
                    }
                } else if path.starts_with("/noquery") {
                    ("text/html", "<html>ready</html>".to_string(), String::new())
                } else if path.contains("?q=alpha") && (!path.contains("%27%20AND") || vulnerable && true_predicate) {
                    ("text/plain", "alpha".to_string(), String::new())
                } else {
                    ("text/plain", "none".to_string(), String::new())
                };
                let status = if path.starts_with("/redirect-") { "302 Found" } else { "200 OK" };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "extended-active-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "extended-active".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();

    async fn wait_job(addr: std::net::SocketAddr, pid: &str, token: &str, route: &str, body: &str) -> serde_json::Value {
        let (code, response) = http_call(addr, "POST", &format!("/api/projects/{pid}/{route}"), Some(token), None, None, Some(body)).await;
        assert_eq!(code, 200, "{response}");
        let mut job: serde_json::Value = serde_json::from_str(&response).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..150 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            let (code, response) = http_call(addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"), Some(token), None, None, None).await;
            assert_eq!(code, 200, "{response}");
            job = serde_json::from_str(&response).unwrap();
        }
        assert_eq!(job["status"], "completed", "{job}");
        job
    }

    for path in ["vulnerable", "fixed"] {
        let request = format!(r#"{{"target":"http://127.0.0.1:{target_port}/{path}?q=alpha","mode":"crawl_and_audit","audit_level":"extended_active","max_depth":0,"max_pages":2}}"#);
        let job = wait_job(node.api_addr, &pid, token, "quickscan", &request).await;
        assert_eq!(job["audit_level"], "extended_active");
        assert_eq!(job["audit_requests_sent"], 11, "{job}");
        assert_eq!(job["audit_check_coverage"].as_array().unwrap().len(), 12, "{job}");
        let boolean = job["audit_check_coverage"].as_array().unwrap().iter().find(|check| check["check_id"] == "active.boolean_sqli_string").unwrap();
        assert_eq!(boolean["status"], "completed", "{job}");
        assert_eq!(boolean["probe_exchange_ids"].as_array().unwrap().len(), 4, "{job}");
        assert_eq!(boolean["finding_ids"].as_array().unwrap().len(), usize::from(path == "vulnerable"), "{job}");
        assert_eq!(job["audit_checks_skipped"], 6, "{job}");
        assert_eq!(job["findings_count"], u64::from(path == "vulnerable"), "{job}");
    }
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"), Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    let host_id = tree["roots"][0]["id"].as_str().unwrap();
    let selected = format!(r#"{{"node_id":"{host_id}","audit_level":"extended_active"}}"#);
    let selected_job = wait_job(node.api_addr, &pid, token, "sitemap/audit", &selected).await;
    assert_eq!(selected_job["operation"], "selected_audit");
    assert_eq!(selected_job["audit_requests_sent"], 22, "{selected_job}");
    assert_eq!(selected_job["audit_check_coverage"].as_array().unwrap().len(), 24, "{selected_job}");
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/findings"), Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let findings: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert!(findings.iter().any(|finding| finding["rule_id"] == "active.boolean_sqli_string"));
    let noquery = format!(r#"{{"target":"http://127.0.0.1:{target_port}/noquery","mode":"crawl_and_audit","audit_level":"extended_active","max_depth":0,"max_pages":2}}"#);
    let skipped = wait_job(node.api_addr, &pid, token, "quickscan", &noquery).await;
    assert_eq!(skipped["audit_requests_sent"], 5, "{skipped}");
    assert_eq!(skipped["audit_checks_skipped"], 8, "{skipped}");
    let boolean = skipped["audit_check_coverage"].as_array().unwrap().iter().find(|check| check["check_id"] == "active.boolean_sqli_string").unwrap();
    assert_eq!(boolean["status"], "skipped");
    assert!(boolean["reason"].as_str().unwrap().contains("no valued query"));
    assert!(skipped["audit_skip_reasons"][0].as_str().unwrap().contains("no valued query"), "{skipped}");
    for route in ["files-vulnerable", "files-fixed"] {
        let request = format!(r#"{{"target":"http://127.0.0.1:{target_port}/{route}?file=readme.txt","mode":"crawl_and_audit","audit_level":"extended_active","max_depth":0,"max_pages":2}}"#);
        let job = wait_job(node.api_addr, &pid, token, "quickscan", &request).await;
        assert_eq!(job["audit_requests_sent"], 15, "{job}");
        let path_check = job["audit_check_coverage"].as_array().unwrap().iter()
            .find(|check| check["check_id"] == "active.unix_path_traversal_read").unwrap();
        assert_eq!(path_check["status"], "completed", "{job}");
        assert_eq!(path_check["probe_exchange_ids"].as_array().unwrap().len(), 2, "{job}");
        assert_eq!(path_check["finding_ids"].as_array().unwrap().len(), usize::from(route == "files-vulnerable"), "{job}");
        assert_eq!(job["findings_count"], u64::from(route == "files-vulnerable"), "{job}");
    }
    for route in ["files-windows-vulnerable", "files-windows-fixed"] {
        let request = format!(r#"{{"target":"http://127.0.0.1:{target_port}/{route}?file=readme.txt","mode":"crawl_and_audit","audit_level":"extended_active","max_depth":0,"max_pages":2}}"#);
        let job = wait_job(node.api_addr, &pid, token, "quickscan", &request).await;
        assert_eq!(job["audit_requests_sent"], 15, "{job}");
        let check = job["audit_check_coverage"].as_array().unwrap().iter()
            .find(|check| check["check_id"] == "active.windows_path_traversal_read").unwrap();
        assert_eq!(check["status"], "completed", "{job}");
        assert_eq!(check["probe_exchange_ids"].as_array().unwrap().len(), 2);
        assert_eq!(check["finding_ids"].as_array().unwrap().len(), usize::from(route == "files-windows-vulnerable"));
    }
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"), Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    let endpoint = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|entry| entry["path"] == "/files-windows-vulnerable").unwrap();
    let selected = format!(r#"{{"node_id":"{}","audit_level":"extended_active"}}"#,
        endpoint["id"].as_str().unwrap());
    let selected_job = wait_job(node.api_addr, &pid, token, "sitemap/audit", &selected).await;
    assert!(selected_job["audit_check_coverage"].as_array().unwrap().iter().any(|check|
        check["check_id"] == "active.windows_path_traversal_read"
            && check["finding_ids"].as_array().is_some_and(|ids| !ids.is_empty())), "{selected_job}");
    for route in ["cors-vulnerable", "cors-fixed"] {
        let request = format!(r#"{{"target":"http://127.0.0.1:{target_port}/{route}","mode":"crawl_and_audit","audit_level":"extended_active","max_depth":0,"max_pages":2}}"#);
        let job = wait_job(node.api_addr, &pid, token, "quickscan", &request).await;
        assert_eq!(job["audit_requests_sent"], 5, "{job}");
        let cors = job["audit_check_coverage"].as_array().unwrap().iter()
            .find(|check| check["check_id"] == "active.cors_arbitrary_origin_credentials").unwrap();
        assert_eq!(cors["status"], "completed", "{job}");
        assert_eq!(cors["probe_exchange_ids"].as_array().unwrap().len(), 2, "{job}");
        assert_eq!(cors["finding_ids"].as_array().unwrap().len(), usize::from(route == "cors-vulnerable"), "{job}");
    }
    for route in ["template-vulnerable", "template-fixed"] {
        let request = format!(r#"{{"target":"http://127.0.0.1:{target_port}/{route}?q=alpha","mode":"crawl_and_audit","audit_level":"extended_active","max_depth":0,"max_pages":2}}"#);
        let job = wait_job(node.api_addr, &pid, token, "quickscan", &request).await;
        assert_eq!(job["audit_requests_sent"], 11, "{job}");
        let template = job["audit_check_coverage"].as_array().unwrap().iter()
            .find(|check| check["check_id"] == "active.template_arithmetic_expression").unwrap();
        assert_eq!(template["status"], "completed", "{job}");
        assert_eq!(template["probe_exchange_ids"].as_array().unwrap().len(), 2, "{job}");
        assert_eq!(template["finding_ids"].as_array().unwrap().len(), usize::from(route == "template-vulnerable"), "{job}");
    }
    for route in ["redirect-vulnerable", "redirect-fixed"] {
        let request = format!(r#"{{"target":"http://127.0.0.1:{target_port}/{route}?next=/home","mode":"crawl_and_audit","audit_level":"extended_active","max_depth":0,"max_pages":2}}"#);
        let job = wait_job(node.api_addr, &pid, token, "quickscan", &request).await;
        assert_eq!(job["audit_requests_sent"], 5, "{job}");
        let redirect = job["audit_check_coverage"].as_array().unwrap().iter()
            .find(|check| check["check_id"] == "active.server_side_open_redirect").unwrap();
        assert_eq!(redirect["status"], "completed", "{job}");
        assert_eq!(redirect["probe_exchange_ids"].as_array().unwrap().len(), 2, "{job}");
        assert_eq!(redirect["finding_ids"].as_array().unwrap().len(), usize::from(route == "redirect-vulnerable"), "{job}");
    }
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"), Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    let redirect_endpoint = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|entry| entry["path"] == "/redirect-vulnerable").unwrap();
    let selected_redirect = format!(r#"{{"node_id":"{}","audit_level":"extended_active"}}"#,
        redirect_endpoint["id"].as_str().unwrap());
    let selected_redirect_job = wait_job(node.api_addr, &pid, token, "sitemap/audit", &selected_redirect).await;
    assert!(selected_redirect_job["audit_check_coverage"].as_array().unwrap().iter().any(|check|
        check["check_id"] == "active.server_side_open_redirect"
            && check["finding_ids"].as_array().is_some_and(|ids| !ids.is_empty())), "{selected_redirect_job}");
    let template_endpoint = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|entry| entry["path"] == "/template-vulnerable").unwrap();
    let selected_template = format!(r#"{{"node_id":"{}","audit_level":"extended_active"}}"#,
        template_endpoint["id"].as_str().unwrap());
    let selected_template_job = wait_job(node.api_addr, &pid, token, "sitemap/audit", &selected_template).await;
    assert!(selected_template_job["audit_check_coverage"].as_array().unwrap().iter().any(|check|
        check["check_id"] == "active.template_arithmetic_expression"
            && check["finding_ids"].as_array().is_some_and(|ids| !ids.is_empty())), "{selected_template_job}");
    for (path, check_id) in [
        ("/files-vulnerable", "active.unix_path_traversal_read"),
        ("/cors-vulnerable", "active.cors_arbitrary_origin_credentials"),
    ] {
        let endpoint = tree["roots"][0]["children"].as_array().unwrap().iter()
            .find(|entry| entry["path"] == path).unwrap();
        let selected_endpoint = format!(r#"{{"node_id":"{}","audit_level":"extended_active"}}"#,
            endpoint["id"].as_str().unwrap());
        let job = wait_job(node.api_addr, &pid, token, "sitemap/audit", &selected_endpoint).await;
        assert!(job["audit_check_coverage"].as_array().unwrap().iter().any(|check|
            check["check_id"] == check_id
                && check["finding_ids"].as_array().is_some_and(|ids| !ids.is_empty())), "{job}");
    }
    for route in ["command-vulnerable", "command-fixed"] {
        let request = format!(r#"{{"target":"http://127.0.0.1:{target_port}/{route}?cmd=echo%20ready","mode":"crawl_and_audit","audit_level":"extended_active","max_depth":0,"max_pages":2}}"#);
        let job = wait_job(node.api_addr, &pid, token, "quickscan", &request).await;
        let shell = job["audit_check_coverage"].as_array().unwrap().iter()
            .find(|check| check["check_id"] == "active.posix_shell_arithmetic_output").unwrap();
        assert_eq!(shell["status"], "completed", "{job}");
        assert_eq!(shell["probe_exchange_ids"].as_array().unwrap().len(), 2, "{job}");
        assert_eq!(shell["finding_ids"].as_array().unwrap().len(), usize::from(route == "command-vulnerable"), "{job}");
    }
    for route in ["numeric-vulnerable", "numeric-fixed"] {
        let request = format!(r#"{{"target":"http://127.0.0.1:{target_port}/{route}?id=1","mode":"crawl_and_audit","audit_level":"extended_active","max_depth":0,"max_pages":2}}"#);
        let job = wait_job(node.api_addr, &pid, token, "quickscan", &request).await;
        let numeric = job["audit_check_coverage"].as_array().unwrap().iter()
            .find(|check| check["check_id"] == "active.boolean_sqli_numeric").unwrap();
        assert_eq!(numeric["status"], "completed", "{job}");
        assert_eq!(numeric["probe_exchange_ids"].as_array().unwrap().len(), 4, "{job}");
        assert_eq!(numeric["finding_ids"].as_array().unwrap().len(), usize::from(route == "numeric-vulnerable"), "{job}");
    }
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"), Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    let endpoint = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|entry| entry["path"] == "/command-vulnerable").unwrap();
    let selected = format!(r#"{{"node_id":"{}","audit_level":"extended_active"}}"#,
        endpoint["id"].as_str().unwrap());
    let selected_job = wait_job(node.api_addr, &pid, token, "sitemap/audit", &selected).await;
    assert!(selected_job["audit_check_coverage"].as_array().unwrap().iter().any(|check|
        check["check_id"] == "active.posix_shell_arithmetic_output"
            && check["finding_ids"].as_array().is_some_and(|ids| !ids.is_empty())), "{selected_job}");
    let numeric_endpoint = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|entry| entry["path"] == "/numeric-vulnerable").unwrap();
    let selected_numeric = format!(r#"{{"node_id":"{}","audit_level":"extended_active"}}"#,
        numeric_endpoint["id"].as_str().unwrap());
    let numeric_job = wait_job(node.api_addr, &pid, token, "sitemap/audit", &selected_numeric).await;
    assert!(numeric_job["audit_check_coverage"].as_array().unwrap().iter().any(|check|
        check["check_id"] == "active.boolean_sqli_numeric"
            && check["finding_ids"].as_array().is_some_and(|ids| !ids.is_empty())), "{numeric_job}");
    node.shutdown();
    server.abort();
}

#[tokio::test]
async fn http_oast_url_fetch_runs_from_quickscan_and_selected_sitemap_audit() {
    use spidertron_core::crawl::parse_quickscan_target;
    use spidertron_proxy::wire::read_raw_http_request;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let token = "oast-scan-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "oast-scan".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let (code, body) = http_call(node.api_addr, "POST", "/api/oast/start", Some(token),
        Some("operator"), None, Some(r#"{"listen_addr":"127.0.0.1:0"}"#)).await;
    assert_eq!(code, 200, "{body}");
    let callback_port = serde_json::from_str::<serde_json::Value>(&body).unwrap()["listen_addr"]
        .as_str().unwrap().rsplit_once(':').unwrap().1.parse::<u16>().unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let target_path = String::from_utf8_lossy(&raw).lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                let route = target_path.split('?').next().unwrap_or("/");
                if route == "/vulnerable" {
                    if let Some(value) = target_path.split_once("url=").map(|(_, value)|
                        value.split('&').next().unwrap_or("")) {
                        if value.starts_with("http://") {
                            if let Ok(parsed) = parse_quickscan_target(value) {
                                if parsed.url.host == "127.0.0.1" && parsed.url.port == callback_port {
                                    if let Ok(mut callback) = TcpStream::connect(("127.0.0.1", callback_port)).await {
                                        let request = format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1:{callback_port}\r\nConnection: close\r\n\r\n", parsed.url.request_target());
                                        let _ = callback.write_all(request.as_bytes()).await;
                                        let mut response = [0u8; 256];
                                        let _ = callback.read(&mut response).await;
                                    }
                                }
                            }
                        }
                    }
                }
                let (status, body) = match route {
                    "/" => ("200 OK", "<html><a href='/vulnerable?url=seed'>Fetch</a><a href='/fixed?url=seed'>Protected</a></html>"),
                    "/vulnerable" | "/fixed" => ("200 OK", "ok"),
                    _ => ("404 Not Found", "missing"),
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });

    async fn wait_job(addr: std::net::SocketAddr, pid: &str, token: &str,
        route: &str, request: serde_json::Value) -> serde_json::Value {
        let (code, body) = http_call(addr, "POST", &format!("/api/projects/{pid}/{route}"),
            Some(token), None, None, Some(&request.to_string())).await;
        assert_eq!(code, 200, "{body}");
        let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..300 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, body) = http_call(addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
                Some(token), None, None, None).await;
            assert_eq!(code, 200, "{body}");
            job = serde_json::from_str(&body).unwrap();
        }
        assert_eq!(job["status"], "completed", "{job}");
        job
    }

    let crawl = wait_job(node.api_addr, &pid, token, "quickscan", serde_json::json!({
        "target": format!("http://127.0.0.1:{target_port}/"),
        "mode": "crawl_and_audit", "audit_level": "extended_active",
        "max_depth": 1, "max_pages": 30, "max_audit_requests": 100,
    })).await;
    let checks: Vec<_> = crawl["audit_check_coverage"].as_array().unwrap().iter()
        .filter(|check| check["check_id"] == "active.http_oast_url_fetch").collect();
    assert_eq!(checks.iter().filter(|check| check["status"] == "completed").count(), 2, "{crawl}");
    assert!(checks.iter().filter(|check| check["status"] == "completed")
        .all(|check| check["insertion_point"] == "query:url"));
    assert_eq!(checks.iter().filter(|check|
        check["finding_ids"].as_array().unwrap().len() == 1).count(), 1);
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/findings"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200);
    let findings: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(findings.iter().filter(|finding|
        finding["rule_id"] == "active.http_oast_url_fetch").count(), 1);

    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200);
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    let endpoint_id = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|entry| entry["path"] == "/vulnerable").unwrap()["id"].as_str().unwrap();
    let selected = wait_job(node.api_addr, &pid, token, "sitemap/audit", serde_json::json!({
        "node_id": endpoint_id, "audit_level": "extended_active",
    })).await;
    assert!(selected["audit_check_coverage"].as_array().unwrap().iter().any(|check|
        check["check_id"] == "active.http_oast_url_fetch" && check["status"] == "completed"
            && check["probe_exchange_ids"].as_array().unwrap().len() == 2
            && check["finding_ids"].as_array().unwrap().len() == 1), "{selected}");

    let (code, _) = http_call(node.api_addr, "POST", "/api/oast/stop", Some(token),
        Some("operator"), None, None).await;
    assert_eq!(code, 200);
    let skipped = wait_job(node.api_addr, &pid, token, "sitemap/audit", serde_json::json!({
        "node_id": endpoint_id, "audit_level": "extended_active",
    })).await;
    assert!(skipped["audit_check_coverage"].as_array().unwrap().iter().any(|check|
        check["check_id"] == "active.http_oast_url_fetch" && check["status"] == "skipped"
            && check["reason"].as_str().unwrap().contains("not running")), "{skipped}");

    node.shutdown();
    target.abort();
}

#[tokio::test]
async fn large_bundle_endpoints_are_crawled_audited_and_reported_as_agent_findings() {
    use spidertron_proxy::wire::read_raw_http_request;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    let token = "agent-findings-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "agent-findings".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_by_target = Arc::clone(&seen);
    // A single-page application: the only link to its API is a template literal placed
    // after 600 KiB of other code in the bundle, past the former 512 KiB discovery cap.
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen_by_target);
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let request = String::from_utf8_lossy(&raw);
                let path = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/").to_string();
                seen.lock().unwrap().push(path.clone());
                // The shell page is also the catch-all for client-side routes, and its second
                // script tag is relative, as a bundler writes it.
                let shell = "<html><head><title>shop</title></head><body><app-root></app-root><script src='/main.js'></script><script src='vendor.js'></script></body></html>";
                let (status, ctype, body) = if path == "/" || path == "/account" || path == "/account/orders" {
                    ("200 OK", "text/html", shell.to_string())
                } else if path == "/vendor.js" {
                    ("200 OK", "application/javascript", "var routes=['/account','/account/orders'];".to_string())
                } else if path == "/main.js" {
                    let mut js = "var filler=0;\n".repeat(600 * 1024 / 14);
                    // Markup inside a bundle must not make the crawler read it as a page.
                    js.push_str("t=`<a href=\"phantom-from-template\">x</a><form action=\"phantom-form\">`;");
                    js.push_str("search(e){return this.http.get(`${this.host}/rest/items/search?q=${e}`)}");
                    js.push_str("rm(id){return this.http.post(`${this.host}/rest/items/remove`,{id})}");
                    ("200 OK", "application/javascript", js)
                } else if path.starts_with("/rest/items/search") {
                    if path.contains("%27") || path.contains('\'') {
                        ("500 Internal Server Error", "application/json",
                         r#"{"error":"SQLITE_ERROR: unrecognized token near line 1"}"#.to_string())
                    } else { ("200 OK", "application/json", r#"{"data":[]}"#.to_string()) }
                } else { ("404 Not Found", "text/plain", "missing".to_string()) };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });

    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
        Some(token), None, None, Some(&serde_json::json!({
            "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl_and_audit",
            "audit_level": "basic_active", "max_depth": 4, "requests_per_second": 100.0,
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let jid = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().to_string();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let job = loop {
        let (_, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{jid}"), Some(token), None, None, None).await;
        let job: serde_json::Value = serde_json::from_str(&body).unwrap();
        if job["status"] != "running" { break job; }
        assert!(std::time::Instant::now() < deadline, "{job}");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    };
    assert_eq!(job["status"], "completed", "{job}");
    let requested = seen.lock().unwrap().clone();
    assert!(requested.iter().any(|p| p == "/rest/items/search?q=1"), "bundle endpoint was not crawled: {requested:?}");
    assert!(!requested.iter().any(|p| p.contains("phantom")), "markup in a script was read as a page: {requested:?}");
    // The catch-all document served at a client-side route is fetched but not read again, so its
    // relative script is not requested under that route.
    assert!(requested.iter().any(|p| p == "/account/orders"), "{requested:?}");
    assert!(!requested.iter().any(|p| p == "/account/vendor.js"), "a repeated document was read for links: {requested:?}");
    // The crawl sends GET only; the POST-only route is visited as a GET candidate but never mutated.
    assert!(requested.iter().any(|p| p.contains("/rest/items/search?q=") && p != "/rest/items/search?q=1"),
        "the discovered parameter was not probed: {requested:?}");

    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/findings/agent"), Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let page: serde_json::Value = serde_json::from_str(&body).unwrap();
    let first = &page["findings"][0];
    assert_eq!(first["type"], "sql_injection", "{page}");
    assert_eq!(first["actionability"], "exploit_lead", "{page}");
    assert_eq!(first["status"], "tested", "{page}");
    assert_eq!(first["target"], serde_json::json!({"method": "GET", "path": "/rest/items/search", "parameter": "q"}), "{page}");
    assert!(first["evidence_exchange_id"].is_string() && first["next_actions"].as_array().unwrap().len() >= 2, "{page}");
    // Site-wide header findings are folded and placed after anything exploitable.
    let kinds: Vec<&str> = page["findings"].as_array().unwrap().iter().map(|f| f["actionability"].as_str().unwrap()).collect();
    let mut sorted = kinds.clone();
    sorted.sort_by_key(|k| match *k { "exploit_lead" => 0, "exposure" => 1, _ => 2 });
    assert_eq!(kinds, sorted, "{page}");
    assert!(page["by_actionability"]["hardening"].as_u64().unwrap() >= 1, "{page}");

    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/findings/agent?actionability=exploit_lead&limit=1"), Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let leads: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(leads["findings"].as_array().unwrap().len(), 1, "{leads}");
    for bad in ["actionability=urgent", "limit=0", "limit=101"] {
        let (code, _) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/findings/agent?{bad}"), Some(token), None, None, None).await;
        assert_eq!(code, 400, "{bad}");
    }
    let (code, _) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/findings/agent"), None, None, None, None).await;
    assert_eq!(code, 401);

    // The application map built from the same crawl: the searched route with its parameter,
    // and the POST the bundle declares but nothing has sent.
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/surface/agent"), Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let map: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = map["endpoints"].as_array().unwrap();
    let find = |method: &str, path: &str| rows.iter().find(|r| r["method"] == method && r["path"] == path)
        .unwrap_or_else(|| panic!("{method} {path} missing from {map}"));
    let search = find("GET", "/rest/items/search");
    assert_eq!((search["kind"].as_str(), search["observed"].as_bool(), &search["query_parameters"]),
               (Some("api"), Some(true), &serde_json::json!(["q"])), "{map}");
    assert_eq!(search["statuses"], serde_json::json!([200]), "probe responses must not describe the endpoint: {map}");
    assert!(search["sample_exchange_id"].is_string(), "{map}");
    let remove = find("POST", "/rest/items/remove");
    assert_eq!((remove["observed"].as_bool(), remove["requests"].as_u64()), (Some(false), Some(0)), "{map}");
    assert!(!rows.iter().any(|r| r["path"] == "/main.js"), "assets are not listed by default: {map}");
    assert_eq!(map["by_kind"]["asset"], 2, "{map}");
    let before = seen.lock().unwrap().len();
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/surface/agent?kind=asset&contains=main"), Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["total"], 1, "{body}");
    assert_eq!(seen.lock().unwrap().len(), before, "building the map sent traffic");
    for bad in ["kind=everything", "limit=0", "limit=201"] {
        let (code, _) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/surface/agent?{bad}"), Some(token), None, None, None).await;
        assert_eq!(code, 400, "{bad}");
    }
    let (code, _) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/surface/agent"), None, None, None, None).await;
    assert_eq!(code, 401);
    target.abort();
}

#[tokio::test]
async fn quickscan_without_a_page_limit_crawls_everything_and_is_tracked_as_tasks() {
    use spidertron_proxy::wire::read_raw_http_request;
    use tokio::net::TcpListener;

    let token = "scan-task-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "scan-tasks".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // Sixty linked pages: more than the former default limit of forty.
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let request = String::from_utf8_lossy(&raw);
                let path = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, body) = if path == "/" {
                    ("200 OK", (0..60).map(|i| format!("<a href='/page/{i}'>p</a>")).collect::<String>())
                } else if path.starts_with("/page/") {
                    ("200 OK", "<html>leaf</html>".to_string())
                } else { ("404 Not Found", "missing".to_string()) };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });

    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
        Some(token), None, None, Some(&serde_json::json!({
            "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl_and_audit",
            "audit_level": "passive", "max_depth": 1,
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let started: serde_json::Value = serde_json::from_str(&body).unwrap();
    let jid = started["id"].as_str().unwrap().to_string();
    assert_eq!(started["max_pages"], 0, "{started}");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let mut seen_running = false;
    let job = loop {
        let (_, tasks) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/tasks"), Some(token), None, None, None).await;
        seen_running |= tasks.contains("in_progress");
        let (_, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{jid}"), Some(token), None, None, None).await;
        let job: serde_json::Value = serde_json::from_str(&body).unwrap();
        if job["status"] != "running" { break job; }
        assert!(std::time::Instant::now() < deadline, "{job}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(job["status"], "completed", "{job}");
    assert!(job["pages_by_depth"][1].as_u64().unwrap() == 60, "{job}");
    assert!(!job["error_text"].as_str().unwrap().contains("page limit"), "{job}");
    assert!(seen_running, "no task was in progress while the job ran");

    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/tasks"), Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let tasks: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    let find = |kind: &str| tasks.iter().find(|t| t["id"] == format!("scan-{jid}-{kind}")).unwrap_or_else(|| panic!("{kind}: {body}"));
    let (crawl, audit) = (find("crawl"), find("audit"));
    for task in [crawl, audit] {
        assert_eq!(task["status"], "done", "{task}");
        assert_eq!(task["external_ref"], format!("scan:{jid}"), "{task}");
        assert_eq!(task["assignee"], "spidertron", "{task}");
    }
    assert!(crawl["title"].as_str().unwrap().starts_with("Crawl http://127.0.0.1:"), "{crawl}");
    assert!(crawl["description"].as_str().unwrap().contains("pages,"), "{crawl}");
    assert!(audit["title"].as_str().unwrap().ends_with("(passive)"), "{audit}");
    assert!(audit["description"].as_str().unwrap().contains("responses inspected"), "{audit}");

    // An explicit limit still stops the crawl and the tasks carry that outcome.
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
        Some(token), None, None, Some(&serde_json::json!({
            "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl", "max_depth": 1, "max_pages": 5,
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let limited = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().to_string();
    let job = loop {
        let (_, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{limited}"), Some(token), None, None, None).await;
        let job: serde_json::Value = serde_json::from_str(&body).unwrap();
        if job["status"] != "running" { break job; }
        assert!(std::time::Instant::now() < deadline, "{job}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(job["status"], "incomplete", "{job}");
    assert!(job["error_text"].as_str().unwrap().contains("page limit of 5"), "{job}");
    let (_, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/tasks"), Some(token), None, None, None).await;
    let tasks: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    let crawl = tasks.iter().find(|t| t["id"] == format!("scan-{limited}-crawl")).unwrap();
    assert_eq!(crawl["status"], "incomplete", "{crawl}");
    assert!(crawl["description"].as_str().unwrap().contains("page limit of 5"), "{crawl}");
    assert!(!tasks.iter().any(|t| t["id"] == format!("scan-{limited}-audit")), "{body}");
    node.shutdown();
    target.abort();
}

#[tokio::test]
async fn intrusive_pg_timing_runs_from_quickscan_and_selected_sitemap_audit() {
    use spidertron_proxy::wire::read_raw_http_request;
    use tokio::net::TcpListener;

    let token = "timing-scan-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "timing-scan".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let request = String::from_utf8_lossy(&raw);
                let path = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");
                let route = path.split('?').next().unwrap_or("/");
                if matches!(route, "/vuln" | "/vulnstr") && request.contains("pg_sleep(0.9)") {
                    tokio::time::sleep(std::time::Duration::from_millis(900)).await;
                }
                let (status, content_type, body) = match route {
                    "/" => ("200 OK", "text/html", "<html><a href='/vuln?id=1'>Vulnerable</a><a href='/fixed?id=1'>Fixed</a><a href='/vulnstr?name=alpha'>String</a><a href='/fixedstr?name=alpha'>Fixed string</a></html>"),
                    "/vuln" | "/fixed" | "/vulnstr" | "/fixedstr" => ("200 OK", "text/plain", "ready"),
                    _ => ("404 Not Found", "text/plain", "missing"),
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });

    async fn wait_job(addr: std::net::SocketAddr, pid: &str, token: &str,
        route: &str, request: serde_json::Value) -> serde_json::Value {
        let (code, body) = http_call(addr, "POST", &format!("/api/projects/{pid}/{route}"),
            Some(token), None, None, Some(&request.to_string())).await;
        assert_eq!(code, 200, "{body}");
        let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..600 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, body) = http_call(addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
                Some(token), None, None, None).await;
            assert_eq!(code, 200, "{body}");
            job = serde_json::from_str(&body).unwrap();
        }
        assert_eq!(job["status"], "completed", "{job}");
        job
    }

    /// Timing checks of this kind that sent their four probes and reported a finding.
    fn delays_found(job: &serde_json::Value, check_id: &str) -> usize {
        job["audit_check_coverage"].as_array().unwrap().iter().filter(|check|
            check["check_id"] == check_id && check["status"] == "completed"
                && check["probe_exchange_ids"].as_array().unwrap().len() == 4
                && check["finding_ids"].as_array().unwrap().len() == 1).count()
    }

    /// Runs a job again, at most twice, while `missed` says it found no delay.
    ///
    /// The check compares five response times and reports nothing when one of them is
    /// more than 400 ms off, which a busy machine causes now and then. A release run
    /// failed that way on 2026-12-04. The assertions after each call are unchanged, so
    /// an endpoint that is never detected still fails, and so does a finding on a
    /// fixed endpoint, which no job is repeated for.
    async fn timed_job(addr: std::net::SocketAddr, pid: &str, token: &str, route: &str,
        request: serde_json::Value, missed: fn(&serde_json::Value) -> bool) -> serde_json::Value {
        let mut job = wait_job(addr, pid, token, route, request.clone()).await;
        for _ in 0..2 {
            if !missed(&job) { break; }
            job = wait_job(addr, pid, token, route, request.clone()).await;
        }
        job
    }

    let crawl = wait_job(node.api_addr, &pid, token, "quickscan", serde_json::json!({
        "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl",
        "max_depth": 1, "max_pages": 30,
    })).await;
    assert_eq!(crawl["audit_requests_sent"], 0);
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    let endpoint_id = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|entry| entry["path"] == "/vuln").unwrap()["id"].as_str().unwrap();
    let selected = timed_job(node.api_addr, &pid, token, "sitemap/audit", serde_json::json!({
        "node_id": endpoint_id, "audit_level": "intrusive_active", "max_audit_requests": 44,
    }), |job| delays_found(job, "active.pg_time_sqli_numeric") == 0).await;
    assert_eq!(delays_found(&selected, "active.pg_time_sqli_numeric"), 1, "{selected}");
    let string_id = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|entry| entry["path"] == "/vulnstr").unwrap()["id"].as_str().unwrap();
    let selected_string = timed_job(node.api_addr, &pid, token, "sitemap/audit", serde_json::json!({
        "node_id": string_id, "audit_level": "intrusive_active", "max_audit_requests": 44,
    }), |job| delays_found(job, "active.pg_time_sqli_string") == 0).await;
    assert_eq!(delays_found(&selected_string, "active.pg_time_sqli_string"), 1, "{selected_string}");

    // Each kind has one vulnerable and one fixed endpoint. Two findings of a kind mean
    // the fixed one was reported, and that job is not repeated.
    let audited = timed_job(node.api_addr, &pid, token, "quickscan", serde_json::json!({
        "target": format!("http://127.0.0.1:{port}/"),
        "mode": "crawl_and_audit", "audit_level": "intrusive_active",
        "max_depth": 1, "max_pages": 30, "max_audit_requests": 200,
    }), |job| {
        let found = [delays_found(job, "active.pg_time_sqli_numeric"), delays_found(job, "active.pg_time_sqli_string")];
        found.contains(&0) && !found.contains(&2)
    }).await;
    let checks: Vec<_> = audited["audit_check_coverage"].as_array().unwrap().iter()
        .filter(|check| check["check_id"] == "active.pg_time_sqli_numeric"
            && check["status"] == "completed").collect();
    assert_eq!(checks.len(), 2, "{audited}");
    assert_eq!(checks.iter().filter(|check|
        check["finding_ids"].as_array().unwrap().len() == 1).count(), 1, "{audited}");
    let string_checks: Vec<_> = audited["audit_check_coverage"].as_array().unwrap().iter()
        .filter(|check| check["check_id"] == "active.pg_time_sqli_string"
            && check["status"] == "completed").collect();
    assert_eq!(string_checks.len(), 2, "{audited}");
    assert_eq!(string_checks.iter().filter(|check|
        check["finding_ids"].as_array().unwrap().len() == 1).count(), 1, "{audited}");
    node.shutdown();
    target.abort();
}

#[tokio::test]
async fn intrusive_host_and_forwarded_redirects_run_from_quickscan_and_selected_sitemap_audit() {
    use spidertron_proxy::wire::read_raw_http_request;
    use tokio::net::TcpListener;

    let token = "host-redirect-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "host-redirect".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let request = String::from_utf8_lossy(&raw);
                let route = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/").split('?').next().unwrap_or("/");
                let host = request.lines().find_map(|line| line.strip_prefix("Host: ")).unwrap_or("");
                let forwarded = request.lines().find_map(|line| line.strip_prefix("X-Forwarded-Host: ")).unwrap_or("");
                let marker = if route.starts_with("/forward") { forwarded } else { host };
                let response = if matches!(route, "/hostvuln" | "/forwardvuln") && marker.starts_with("spdr-") {
                    format!("HTTP/1.1 302 Found\r\nLocation: https://{marker}/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                } else {
                    let (status, content_type, body) = match route {
                        "/" => ("200 OK", "text/html", "<html><a href='/hostvuln'>Vulnerable</a><a href='/hostfixed'>Fixed</a><a href='/forwardvuln'>Forwarded vulnerable</a><a href='/forwardfixed'>Forwarded fixed</a></html>"),
                        "/hostvuln" | "/hostfixed" | "/forwardvuln" | "/forwardfixed" => ("200 OK", "text/plain", "ready"),
                        _ => ("404 Not Found", "text/plain", "missing"),
                    };
                    format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                };
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    async fn wait_job(addr: std::net::SocketAddr, pid: &str, token: &str,
        route: &str, request: serde_json::Value) -> serde_json::Value {
        let (code, body) = http_call(addr, "POST", &format!("/api/projects/{pid}/{route}"),
            Some(token), None, None, Some(&request.to_string())).await;
        assert_eq!(code, 200, "{body}");
        let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..600 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, body) = http_call(addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
                Some(token), None, None, None).await;
            assert_eq!(code, 200, "{body}");
            job = serde_json::from_str(&body).unwrap();
        }
        assert_eq!(job["status"], "completed", "{job}");
        job
    }

    let crawl = wait_job(node.api_addr, &pid, token, "quickscan", serde_json::json!({
        "target": format!("http://127.0.0.1:{port}/"), "mode": "crawl",
        "max_depth": 1, "max_pages": 30,
    })).await;
    assert_eq!(crawl["audit_requests_sent"], 0);
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    let endpoint_id = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|entry| entry["path"] == "/hostvuln").unwrap()["id"].as_str().unwrap();
    let selected = wait_job(node.api_addr, &pid, token, "sitemap/audit", serde_json::json!({
        "node_id": endpoint_id, "audit_level": "intrusive_active", "max_audit_requests": 48,
    })).await;
    assert!(selected["audit_check_coverage"].as_array().unwrap().iter().any(|check|
        check["check_id"] == "active.host_header_redirect_influence" && check["status"] == "completed"
            && check["probe_exchange_ids"].as_array().unwrap().len() == 2
            && check["finding_ids"].as_array().unwrap().len() == 1), "{selected}");
    let forwarded_id = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|entry| entry["path"] == "/forwardvuln").unwrap()["id"].as_str().unwrap();
    let selected_forwarded = wait_job(node.api_addr, &pid, token, "sitemap/audit", serde_json::json!({
        "node_id": forwarded_id, "audit_level": "intrusive_active", "max_audit_requests": 48,
    })).await;
    assert!(selected_forwarded["audit_check_coverage"].as_array().unwrap().iter().any(|check|
        check["check_id"] == "active.forwarded_host_redirect_influence" && check["status"] == "completed"
            && check["probe_exchange_ids"].as_array().unwrap().len() == 2
            && check["finding_ids"].as_array().unwrap().len() == 1), "{selected_forwarded}");
    let audited = wait_job(node.api_addr, &pid, token, "quickscan", serde_json::json!({
        "target": format!("http://127.0.0.1:{port}/"),
        "mode": "crawl_and_audit", "audit_level": "intrusive_active",
        "max_depth": 1, "max_pages": 30, "max_audit_requests": 120,
    })).await;
    let checks: Vec<_> = audited["audit_check_coverage"].as_array().unwrap().iter()
        .filter(|check| check["check_id"] == "active.host_header_redirect_influence"
            && check["status"] == "completed").collect();
    assert_eq!(checks.len(), 5, "{audited}");
    assert_eq!(checks.iter().filter(|check|
        check["finding_ids"].as_array().unwrap().len() == 1).count(), 1, "{audited}");
    let forwarded_checks: Vec<_> = audited["audit_check_coverage"].as_array().unwrap().iter()
        .filter(|check| check["check_id"] == "active.forwarded_host_redirect_influence"
            && check["status"] == "completed").collect();
    assert_eq!(forwarded_checks.len(), 5, "{audited}");
    assert_eq!(forwarded_checks.iter().filter(|check|
        check["finding_ids"].as_array().unwrap().len() == 1).count(), 1, "{audited}");
    node.shutdown();
    target.abort();
}

#[tokio::test]
async fn selected_sitemap_post_form_audit_requires_opt_in_and_records_body_probes() {
    use std::sync::{Arc, Mutex};
    use spidertron_proxy::wire::read_raw_http_request;
    use tokio::net::TcpListener;

    let requests = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::clone(&requests);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break; };
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let (_, offset, _) = find_header_end(&raw).unwrap();
                let path = String::from_utf8_lossy(&raw).lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                let origin = String::from_utf8_lossy(&raw).lines()
                    .find_map(|line| line.strip_prefix("Origin: ").map(str::to_string));
                let body = raw[offset..].to_vec();
                seen.lock().unwrap().push(raw);
                let item = body.strip_prefix(b"item=").unwrap_or_default();
                let item = String::from_utf8_lossy(item);
                let rendered = item.split_once("%7B%7B")
                    .and_then(|(prefix, rest)| rest.split_once("%7D%7D")
                        .map(|(expression, suffix)| (prefix, expression, suffix)))
                    .and_then(|(prefix, expression, suffix)| expression.split_once("%2A")
                        .and_then(|(left, right)| Some((prefix, left.parse::<u32>().ok()? * right.parse::<u32>().ok()?, suffix))))
                    .map(|(prefix, product, suffix)| format!("<html>{prefix}{product}{suffix}</html>"));
                let response_body = if path == "/pathfile"
                    && String::from_utf8_lossy(&body).to_ascii_lowercase().contains("%2e%2e%2f")
                    && String::from_utf8_lossy(&body).to_ascii_lowercase().contains("etc%2fpasswd") {
                    "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n".into()
                } else if let Some(rendered) = rendered { rendered }
                else if body.windows(b"spdr_ref_".len()).any(|part| part == b"spdr_ref_") {
                    format!("<html>{}</html>", String::from_utf8_lossy(&body))
                } else { "<html>ready</html>".into() };
                let destination = if path == "/redirect-form" {
                    String::from_utf8_lossy(&body).split('&')
                        .filter_map(|part| part.strip_prefix("next="))
                        .find(|value| value.starts_with("https%3A%2F%2Fspdr-"))
                        .map(|value| value.replace("%3A", ":").replace("%2F", "/"))
                } else { None };
                let (status, headers) = if let Some(destination) = destination {
                    ("302 Found", format!("Location: {destination}\r\n"))
                } else { ("200 OK", String::new()) };
                let headers = if path == "/cors-form" {
                    if let Some(origin) = origin {
                        format!("{headers}Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n")
                    } else { headers }
                } else { headers };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{response_body}", response_body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "selected-form-audit";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "selected-form-audit".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let (scope_code, scope_body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/scope"),
        Some(token), None, None, Some(&serde_json::json!({
            "rule_type": "include", "scheme": "http", "host_pattern": "127.0.0.1",
            "port": port, "enabled": true
        }).to_string())).await;
    assert_eq!(scope_code, 200, "{scope_body}");
    let raw = format!("POST /submit HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\nConnection: close\r\n\r\nitem=seed");
    let (replay_code, replay_body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"),
        Some(token), None, None, Some(&serde_json::json!({
            "target_host": "127.0.0.1", "target_port": port, "use_tls": false,
            "raw_request_text": raw
        }).to_string())).await;
    assert_eq!(replay_code, 200, "{replay_body}");
    let baseline: serde_json::Value = serde_json::from_str(&replay_body).unwrap();
    let baseline_id = baseline["exchange"]["id"].as_str().unwrap();
    let (tree_code, tree_body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"),
        Some(token), None, None, None).await;
    assert_eq!(tree_code, 200, "{tree_body}");
    let tree: serde_json::Value = serde_json::from_str(&tree_body).unwrap();
    let endpoint = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|node| node["path"] == "/submit").unwrap();
    let node_id = endpoint["id"].as_str().unwrap();
    async fn audit(addr: std::net::SocketAddr, pid: &str, token: &str, node_id: &str, level: &str, opt_in: bool) -> serde_json::Value {
        let (code, body) = http_call(addr, "POST", &format!("/api/projects/{pid}/sitemap/audit"),
            Some(token), None, None, Some(&serde_json::json!({
                "node_id": node_id, "audit_level": level, "allow_state_changing": opt_in
            }).to_string())).await;
        assert_eq!(code, 200, "{body}");
        let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..120 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, body) = http_call(addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
                Some(token), None, None, None).await;
            assert_eq!(code, 200, "{body}");
            job = serde_json::from_str(&body).unwrap();
        }
        assert_eq!(job["status"], "completed", "{job}");
        job
    }
    let skipped = audit(node.api_addr, &pid, token, node_id, "basic_active", false).await;
    assert_eq!(skipped["audit_requests_sent"], 0);
    assert_eq!(requests.lock().unwrap().len(), 1);
    assert!(skipped["audit_skip_reasons"].as_array().unwrap().iter()
        .any(|reason| reason.as_str().unwrap().contains("opt-in")));
    let scanned = audit(node.api_addr, &pid, token, node_id, "basic_active", true).await;
    assert_eq!(scanned["audit_requests_sent"], 3, "{scanned}");
    assert_eq!(requests.lock().unwrap().len(), 4);
    assert!(scanned["audit_check_coverage"].as_array().unwrap().iter().all(|check|
        check["insertion_point"] == "form:item" && check["baseline_exchange_id"] == baseline_id));
    assert!(scanned["audit_check_coverage"].as_array().unwrap().iter().any(|check|
        check["check_id"] == "active.reflected_html_marker"
            && check["finding_ids"].as_array().unwrap().len() == 1));
    for request in requests.lock().unwrap().iter().skip(1) {
        assert!(request.starts_with(b"POST /submit HTTP/1.1\r\n"));
        assert!(!request.windows(b"?item=".len()).any(|part| part == b"?item="));
    }
    let extended_skipped = audit(node.api_addr, &pid, token, node_id, "extended_active", false).await;
    assert_eq!(extended_skipped["audit_requests_sent"], 0);
    assert_eq!(requests.lock().unwrap().len(), 4);
    let extended = audit(node.api_addr, &pid, token, node_id, "extended_active", true).await;
    assert_eq!(extended["audit_requests_sent"], 11, "{extended}");
    let boolean = extended["audit_check_coverage"].as_array().unwrap().iter()
        .find(|check| check["check_id"] == "active.boolean_sqli_string").unwrap();
    assert_eq!(boolean["insertion_point"], "form:item");
    assert_eq!(boolean["status"], "completed", "{extended}");
    assert_eq!(boolean["probe_exchange_ids"].as_array().unwrap().len(), 4);
    assert!(boolean["finding_ids"].as_array().unwrap().is_empty());
    let template = extended["audit_check_coverage"].as_array().unwrap().iter()
        .find(|check| check["check_id"] == "active.template_arithmetic_expression").unwrap();
    assert_eq!(template["insertion_point"], "form:item");
    assert_eq!(template["status"], "completed", "{extended}");
    assert_eq!(template["probe_exchange_ids"].as_array().unwrap().len(), 2);
    assert_eq!(template["finding_ids"].as_array().unwrap().len(), 1);
    assert_eq!(requests.lock().unwrap().len(), 15);
    let (direct_code, direct_body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/scan/active"),
        Some(token), None, None, Some(&serde_json::json!({"exchange_id": baseline_id}).to_string())).await;
    assert_eq!(direct_code, 403, "{direct_body}");
    assert_eq!(requests.lock().unwrap().len(), 15);
    let (direct_code, direct_body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/scan/active"),
        Some(token), None, None, Some(&serde_json::json!({
            "exchange_id": baseline_id, "allow_state_changing": true
        }).to_string())).await;
    assert_eq!(direct_code, 200, "{direct_body}");
    let direct: serde_json::Value = serde_json::from_str(&direct_body).unwrap();
    assert_eq!(direct["probes_sent"], 3);
    assert!(direct["check_coverage"].as_array().unwrap().iter().all(|check|
        check["insertion_point"] == "form:item"));
    assert_eq!(requests.lock().unwrap().len(), 18);

    let path_body = "file=readme.txt&keep=unchanged";
    let path_raw = format!("POST /pathfile HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{path_body}", path_body.len());
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"),
        Some(token), None, None, Some(&serde_json::json!({
            "target_host": "127.0.0.1", "target_port": port, "use_tls": false,
            "raw_request_text": path_raw
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let path_baseline: serde_json::Value = serde_json::from_str(&body).unwrap();
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    let path_node_id = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|node| node["path"] == "/pathfile").unwrap()["id"].as_str().unwrap();
    let before_path_audit = requests.lock().unwrap().len();
    let no_opt_in = audit(node.api_addr, &pid, token, path_node_id, "extended_active", false).await;
    assert_eq!(no_opt_in["audit_requests_sent"], 0);
    assert_eq!(requests.lock().unwrap().len(), before_path_audit);
    let path_audit = audit(node.api_addr, &pid, token, path_node_id, "extended_active", true).await;
    let path_check = path_audit["audit_check_coverage"].as_array().unwrap().iter()
        .find(|check| check["check_id"] == "active.unix_path_traversal_read").unwrap();
    assert_eq!(path_check["baseline_exchange_id"], path_baseline["exchange"]["id"]);
    assert_eq!(path_check["insertion_point"], "form:file");
    assert_eq!(path_check["status"], "completed", "{path_audit}");
    assert_eq!(path_check["probe_exchange_ids"].as_array().unwrap().len(), 2);
    assert_eq!(path_check["finding_ids"].as_array().unwrap().len(), 1);
    for id in path_check["probe_exchange_ids"].as_array().unwrap() {
        let id = id.as_str().unwrap();
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges/{id}"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        let detail: serde_json::Value = serde_json::from_str(&body).unwrap();
        use base64::Engine;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(detail["req_raw_base64"].as_str().unwrap()).unwrap();
        assert!(raw.starts_with(b"POST /pathfile HTTP/1.1\r\n"));
        assert!(raw.windows(b"&keep=unchanged".len()).any(|part| part == b"&keep=unchanged"));
        let (_, offset, _) = find_header_end(&raw).unwrap();
        let parsed = spidertron_core::http::parse_raw_request(&raw).unwrap();
        assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap()
            .parse::<usize>().unwrap(), raw.len() - offset);
    }
    let redirect_body = "next=%2Fhome&keep=unchanged";
    let redirect_raw = format!("POST /redirect-form HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{redirect_body}", redirect_body.len());
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"),
        Some(token), None, None, Some(&serde_json::json!({
            "target_host": "127.0.0.1", "target_port": port, "use_tls": false,
            "raw_request_text": redirect_raw
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let redirect_baseline: serde_json::Value = serde_json::from_str(&body).unwrap();
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    let redirect_node_id = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|node| node["path"] == "/redirect-form").unwrap()["id"].as_str().unwrap();
    let before_redirect_audit = requests.lock().unwrap().len();
    let no_opt_in = audit(node.api_addr, &pid, token, redirect_node_id, "extended_active", false).await;
    assert_eq!(no_opt_in["audit_requests_sent"], 0);
    assert_eq!(requests.lock().unwrap().len(), before_redirect_audit);
    let redirect_audit = audit(node.api_addr, &pid, token, redirect_node_id, "extended_active", true).await;
    let redirect_check = redirect_audit["audit_check_coverage"].as_array().unwrap().iter()
        .find(|check| check["check_id"] == "active.server_side_open_redirect").unwrap();
    assert_eq!(redirect_check["baseline_exchange_id"], redirect_baseline["exchange"]["id"]);
    assert_eq!(redirect_check["insertion_point"], "form:next");
    assert_eq!(redirect_check["status"], "completed", "{redirect_audit}");
    assert_eq!(redirect_check["probe_exchange_ids"].as_array().unwrap().len(), 2);
    assert_eq!(redirect_check["finding_ids"].as_array().unwrap().len(), 1);
    for id in redirect_check["probe_exchange_ids"].as_array().unwrap() {
        let id = id.as_str().unwrap();
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges/{id}"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        let detail: serde_json::Value = serde_json::from_str(&body).unwrap();
        use base64::Engine;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(detail["req_raw_base64"].as_str().unwrap()).unwrap();
        assert!(raw.starts_with(b"POST /redirect-form HTTP/1.1\r\n"));
        assert!(raw.windows(b"&keep=unchanged".len()).any(|part| part == b"&keep=unchanged"));
        assert!(raw.windows(b"next=https%3A%2F%2Fspdr-".len())
            .any(|part| part == b"next=https%3A%2F%2Fspdr-"));
        let (_, offset, _) = find_header_end(&raw).unwrap();
        let parsed = spidertron_core::http::parse_raw_request(&raw).unwrap();
        assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap()
            .parse::<usize>().unwrap(), raw.len() - offset);
    }
    let cors_body = "item=seed&keep=unchanged";
    let cors_raw = format!("POST /cors-form HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cors_body}", cors_body.len());
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"),
        Some(token), None, None, Some(&serde_json::json!({
            "target_host": "127.0.0.1", "target_port": port, "use_tls": false,
            "raw_request_text": cors_raw
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let cors_baseline: serde_json::Value = serde_json::from_str(&body).unwrap();
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    let cors_node_id = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|node| node["path"] == "/cors-form").unwrap()["id"].as_str().unwrap();
    let before_cors_audit = requests.lock().unwrap().len();
    let no_opt_in = audit(node.api_addr, &pid, token, cors_node_id, "extended_active", false).await;
    assert_eq!(no_opt_in["audit_requests_sent"], 0);
    assert_eq!(requests.lock().unwrap().len(), before_cors_audit);
    let cors_audit = audit(node.api_addr, &pid, token, cors_node_id, "extended_active", true).await;
    let cors_check = cors_audit["audit_check_coverage"].as_array().unwrap().iter()
        .find(|check| check["check_id"] == "active.cors_arbitrary_origin_credentials").unwrap();
    assert_eq!(cors_check["baseline_exchange_id"], cors_baseline["exchange"]["id"]);
    assert_eq!(cors_check["insertion_point"], "header:Origin");
    assert_eq!(cors_check["status"], "completed", "{cors_audit}");
    assert_eq!(cors_check["probe_exchange_ids"].as_array().unwrap().len(), 2);
    assert_eq!(cors_check["finding_ids"].as_array().unwrap().len(), 1);
    let cors_requests: Vec<Vec<u8>> = requests.lock().unwrap().iter()
        .skip(before_cors_audit).filter(|raw| raw.starts_with(b"POST /cors-form "))
        .filter(|raw| raw.windows(b"Origin: https://".len()).any(|part| part == b"Origin: https://"))
        .cloned().collect();
    assert_eq!(cors_requests.len(), 2);
    for raw in cors_requests {
        let (_, offset, _) = find_header_end(&raw).unwrap();
        assert_eq!(&raw[offset..], cors_body.as_bytes());
        let parsed = spidertron_core::http::parse_raw_request(&raw).unwrap();
        assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap()
            .parse::<usize>().unwrap(), cors_body.len());
    }
    node.shutdown();
    server.abort();
}

#[tokio::test]
async fn selected_sitemap_json_post_audit_requires_opt_in_and_records_field_probes() {
    use spidertron_proxy::wire::read_raw_http_request;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let seen = Arc::clone(&requests);
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let (_, offset, _) = spidertron_core::http::find_header_end(&raw).unwrap();
                let json: serde_json::Value = serde_json::from_slice(&raw[offset..]).unwrap();
                let first = json["item"]["name"].as_str().unwrap_or("");
                let last = json["inputs"][4].as_str().unwrap_or("");
                let rendered = first.split_once("{{")
                    .and_then(|(prefix, rest)| rest.split_once("}}")
                        .map(|(expression, suffix)| (prefix, expression, suffix)))
                    .and_then(|(prefix, expression, suffix)| expression.split_once('*')
                        .and_then(|(left, right)| Some(format!("{prefix}{}{suffix}",
                            left.parse::<u32>().ok()? * right.parse::<u32>().ok()?))));
                let body = if first.contains("' AND '1'='2") || first.contains("' AND '2'='3") {
                    "<html>no rows</html>".to_string()
                } else if let Some(rendered) = rendered {
                    format!("<html>{rendered}</html>")
                } else if last.starts_with("spdr_ref_") {
                    format!("<html>{last}</html>")
                } else { "<html>ready</html>".to_string() };
                seen.lock().unwrap().push(raw);
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "selected-json-audit";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "selected-json-audit".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/scope"),
        Some(token), None, None, Some(&serde_json::json!({
            "rule_type": "include", "scheme": "http", "host_pattern": "127.0.0.1",
            "port": port, "enabled": true
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let json_body = r#"{"item":{"name":"seed","keep":7},"inputs":["a","b","c","d","e"]}"#;
    let raw = format!("POST /json HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}", json_body.len());
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"),
        Some(token), None, None, Some(&serde_json::json!({
            "target_host": "127.0.0.1", "target_port": port, "use_tls": false,
            "raw_request_text": raw
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let baseline: serde_json::Value = serde_json::from_str(&body).unwrap();
    let baseline_id = baseline["exchange"]["id"].as_str().unwrap();
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    let node_id = tree["roots"][0]["children"][0]["id"].as_str().unwrap();
    for (opt_in, limit, expected_requests, expected_status) in [
        (false, 18, 0, "completed"),
        (true, 4, 4, "incomplete"),
        (true, 18, 18, "completed"),
    ] {
        let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/sitemap/audit"),
            Some(token), None, None, Some(&serde_json::json!({
                "node_id": node_id, "audit_level": "basic_active",
                "allow_state_changing": opt_in, "max_audit_requests": limit
            }).to_string())).await;
        assert_eq!(code, 200, "{body}");
        let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..200 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
                Some(token), None, None, None).await;
            assert_eq!(code, 200, "{body}");
            job = serde_json::from_str(&body).unwrap();
        }
        assert_eq!(job["status"], expected_status, "{job}");
        assert_eq!(job["audit_requests_sent"], expected_requests, "{job}");
        if opt_in {
            let checks = job["audit_check_coverage"].as_array().unwrap();
            assert_eq!(checks.len(), 18, "{job}");
            assert_eq!(checks.iter().filter(|check| check["status"] == "completed").count(), expected_requests as usize);
            let last_field = checks.iter().find(|check|
                check["check_id"] == "active.reflected_html_marker"
                    && check["insertion_point"].as_str().unwrap().starts_with("json:/inputs/4@")
                    && check["baseline_exchange_id"] == baseline_id).unwrap();
            if limit == 18 {
                assert_eq!(last_field["status"], "completed", "{job}");
                assert_eq!(last_field["finding_ids"].as_array().unwrap().len(), 1);
            } else {
                assert_eq!(last_field["status"], "skipped", "{job}");
                assert!(last_field["reason"].as_str().unwrap().contains("budget"));
                assert!(last_field["finding_ids"].as_array().unwrap().is_empty());
            }
        } else {
            assert!(job["audit_skip_reasons"].as_array().unwrap().iter()
                .any(|reason| reason.as_str().unwrap().contains("opt-in")));
        }
    }
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/sitemap/audit"),
        Some(token), None, None, Some(&serde_json::json!({
            "node_id": node_id, "audit_level": "extended_active",
            "allow_state_changing": true, "max_audit_requests": 30
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = job["id"].as_str().unwrap().to_string();
    for _ in 0..200 {
        if job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(job["status"], "completed", "{job}");
    assert_eq!(job["audit_requests_sent"], 30, "{job}");
    let last_field = job["audit_check_coverage"].as_array().unwrap().iter()
        .find(|check| check["check_id"] == "active.reflected_html_marker"
            && check["insertion_point"].as_str().unwrap().starts_with("json:/inputs/4@")).unwrap();
    assert_eq!(last_field["status"], "completed", "{job}");
    assert_eq!(last_field["finding_ids"].as_array().unwrap().len(), 1);
    let boolean = job["audit_check_coverage"].as_array().unwrap().iter()
        .find(|check| check["check_id"] == "active.boolean_sqli_string").unwrap();
    assert!(boolean["insertion_point"].as_str().unwrap().starts_with("json:/item/name@"));
    assert_eq!(boolean["status"], "completed", "{job}");
    assert_eq!(boolean["probe_exchange_ids"].as_array().unwrap().len(), 4);
    assert_eq!(boolean["finding_ids"].as_array().unwrap().len(), 1);
    let template = job["audit_check_coverage"].as_array().unwrap().iter()
        .find(|check| check["check_id"] == "active.template_arithmetic_expression").unwrap();
    assert!(template["insertion_point"].as_str().unwrap().starts_with("json:/item/name@"));
    assert_eq!(template["status"], "completed", "{job}");
    assert_eq!(template["probe_exchange_ids"].as_array().unwrap().len(), 2);
    assert_eq!(template["finding_ids"].as_array().unwrap().len(), 1);
    assert_eq!(requests.lock().unwrap().len(), 53);

    let number_body = r#"{"item":{"id":1e0},"flag":true}"#;
    let number_raw = format!("POST /jsonnum HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{number_body}", number_body.len());
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"),
        Some(token), None, None, Some(&serde_json::json!({
            "target_host": "127.0.0.1", "target_port": port, "use_tls": false,
            "raw_request_text": number_raw
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let numeric_baseline: serde_json::Value = serde_json::from_str(&body).unwrap();
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    let number_node_id = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|child| child["path"] == "/jsonnum").unwrap()["id"].as_str().unwrap();
    for (level, opt_in, expected_requests) in [
        ("basic_active", true, 0),
        ("extended_active", false, 0),
        ("extended_active", true, 6),
    ] {
        let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/sitemap/audit"),
            Some(token), None, None, Some(&serde_json::json!({
                "node_id": number_node_id, "audit_level": level,
                "allow_state_changing": opt_in, "max_audit_requests": 8
            }).to_string())).await;
        assert_eq!(code, 200, "{body}");
        let mut numeric_job: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = numeric_job["id"].as_str().unwrap().to_string();
        for _ in 0..200 {
            if numeric_job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"),
                Some(token), None, None, None).await;
            assert_eq!(code, 200, "{body}");
            numeric_job = serde_json::from_str(&body).unwrap();
        }
        assert_eq!(numeric_job["status"], "completed", "{numeric_job}");
        assert_eq!(numeric_job["audit_requests_sent"], expected_requests, "{numeric_job}");
        if expected_requests == 6 {
            let checks = numeric_job["audit_check_coverage"].as_array().unwrap();
            let numeric = checks.iter().find(|check| check["check_id"] == "active.boolean_sqli_numeric").unwrap();
            assert_eq!(numeric["baseline_exchange_id"], numeric_baseline["exchange"]["id"]);
            assert!(numeric["insertion_point"].as_str().unwrap().starts_with("json_number:/item/id@"));
            assert_eq!(numeric["status"], "completed");
            assert_eq!(numeric["probe_exchange_ids"].as_array().unwrap().len(), 4);
            assert!(checks.iter().filter(|check| check["check_id"] == "active.reflected_html_marker")
                .all(|check| check["status"] == "skipped"));
        }
    }
    node.shutdown();
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sitemap_retains_old_endpoint_past_snapshot_limit_and_audits_it() {
    use spidertron_core::attribution::{now_ms, ActorAttribution, ActorKind, TrafficSource};
    use spidertron_proxy::wire::read_raw_http_request;
    use spidertron_store::{FindingRecord, NewExchange};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let first_line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let body = format!("<html>{path}</html>");
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "old-sitemap-endpoint";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "old-sitemap-endpoint".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/scope"),
        Some(token), None, None, Some(&serde_json::json!({
            "rule_type": "include", "scheme": "http", "host_pattern": "127.0.0.1",
            "port": port, "enabled": true
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");

    let raw_request = format!("GET /old-unique?q=seed HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"),
        Some(token), None, None, Some(&serde_json::json!({
            "target_host": "127.0.0.1", "target_port": port, "use_tls": false,
            "raw_request_text": raw_request
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let baseline: serde_json::Value = serde_json::from_str(&body).unwrap();
    let baseline_id = baseline["exchange"]["id"].as_str().unwrap().to_string();

    // The old 25,000-summary snapshot hid this real, reachable endpoint.
    let attribution = ActorAttribution::new("synthetic", ActorKind::Engine, None);
    for index in 0..25_000 {
        node.runtime.store.insert_exchange(&NewExchange {
            id: format!("sitemap-filler-{index}"), project_id: pid.clone(),
            scheme: "http".into(), host: "127.0.0.1".into(), port,
            method: "GET".into(),
            path: if index == 0 { "/old-unique-extra" } else { "/noise" }.into(),
            query: String::new(),
            http_version: "HTTP/1.1".into(), status_code: Some(200),
            content_type: "text/plain".into(), duration_ms: 1,
            req_raw: Vec::new(), resp_raw: Vec::new(),
            req_original_raw: Vec::new(), resp_original_raw: Vec::new(),
            interim_responses_raw: Vec::new(), req_headers: vec![], resp_headers: vec![],
            source: TrafficSource::Proxy, attribution: attribution.clone(),
            parent_exchange_id: None, in_scope: true, intercepted: false,
            modified: false, is_websocket: false, tags: vec![], notes: String::new(),
            error_text: String::new(), attempt_state: "completed".into(),
            failure_stage: String::new(), transforms: Vec::new(), truncated: false,
            created_at_ms: now_ms(),
        }).unwrap();
    }
    assert!(!node.runtime.store.list_exchange_summaries(&pid, 25_000).unwrap()
        .iter().any(|exchange| exchange.id == baseline_id));
    let baseline_finding_count = node.runtime.store.list_findings(&pid).unwrap().iter()
        .filter(|finding| finding.exchange_id.as_deref() == Some(baseline_id.as_str()))
        .count();

    // Findings on the oldest exchange remain visible even though the panel's
    // exchange list is bounded to the newest 250. Equal timestamps exercise
    // the ID tie-breaker in the findings cursor.
    for index in 0..205 {
        node.runtime.store.insert_finding(&FindingRecord {
            id: format!("old-finding-{index:03}"), project_id: pid.clone(),
            exchange_id: Some(baseline_id.clone()), rule_id: format!("synthetic.{index}"),
            title: "Synthetic old endpoint finding".into(), severity: "low".into(),
            category: "synthetic".into(), confidence: "high".into(),
            description: String::new(), evidence: String::new(), remediation: String::new(),
            status: "open".into(), actor_name: "synthetic".into(),
            actor_kind: ActorKind::Engine, task_id: None, created_at_ms: 1000,
        }).unwrap();
    }
    for index in 0..513 {
        node.runtime.store.insert_finding(&FindingRecord {
            id: format!("sibling-finding-{index:03}"), project_id: pid.clone(),
            exchange_id: Some("sitemap-filler-0".into()),
            rule_id: format!("synthetic.sibling.{index}"),
            title: "Sibling finding".into(), severity: "high".into(),
            category: "synthetic".into(), confidence: "high".into(),
            description: String::new(), evidence: String::new(), remediation: String::new(),
            status: "open".into(), actor_name: "synthetic".into(),
            actor_kind: ActorKind::Engine, task_id: None, created_at_ms: 2000,
        }).unwrap();
    }

    let branch_url = format!("/api/projects/{pid}/findings?scheme=http&host_exact=127.0.0.1&port={port}&path_prefix=%2Fold-unique&limit=101");
    let mut cursor = String::new();
    let mut finding_ids = Vec::new();
    loop {
        let (code, body) = http_call(node.api_addr, "GET", &format!("{branch_url}{cursor}"),
            Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        let page: Vec<FindingRecord> = serde_json::from_str(&body).unwrap();
        let shown = page.len().min(100);
        finding_ids.extend(page[..shown].iter().map(|finding| finding.id.clone()));
        if page.len() <= 100 { break; }
        let last = &page[shown - 1];
        cursor = format!("&before_created_at_ms={}&before_id={}", last.created_at_ms, last.id);
    }
    assert_eq!(finding_ids.len(), 205 + baseline_finding_count);
    assert!(!finding_ids.iter().any(|id| id.starts_with("sibling-finding-")));
    assert_eq!(finding_ids.iter().collect::<std::collections::HashSet<_>>().len(), finding_ids.len());
    let synthetic_ids: Vec<_> = finding_ids.iter().filter(|id| id.starts_with("old-finding-")).collect();
    assert_eq!(synthetic_ids.len(), 205);
    assert_eq!(synthetic_ids.first().map(|id| id.as_str()), Some("old-finding-204"));
    assert_eq!(synthetic_ids.last().map(|id| id.as_str()), Some("old-finding-000"));
    let (code, body) = http_call(node.api_addr, "GET", &format!("{branch_url}&before_id=old-finding-100"),
        Some(token), None, None, None).await;
    assert_eq!(code, 400, "{body}");
    let (code, body) = http_call(node.api_addr, "GET", &branch_url.replace("host_exact=127.0.0.1", "host_exact=other.local"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body, "[]");

    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"),
        Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let tree: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(tree["total_exchanges"], 25_001, "{tree}");
    let endpoint = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|entry| entry["path"] == "/old-unique")
        .unwrap_or_else(|| panic!("older endpoint missing from paged Site Map: {tree}"));
    assert_eq!(endpoint["request_count"], 1);
    assert_eq!(endpoint["subtree_finding_count"], 205 + baseline_finding_count);
    assert_eq!(endpoint["latest_exchange_id"], baseline_id);
    let node_id = endpoint["id"].as_str().unwrap();
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/sitemap/audit"),
        Some(token), None, None, Some(&serde_json::json!({
            "node_id": node_id, "audit_level": "basic_active"
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let mut job: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = job["id"].as_str().unwrap().to_string();
    for _ in 0..200 {
        if job["status"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let (code, body) = http_call(node.api_addr, "GET",
            &format!("/api/projects/{pid}/quickscan/{id}"), Some(token), None, None, None).await;
        assert_eq!(code, 200, "{body}");
        job = serde_json::from_str(&body).unwrap();
    }
    assert_eq!(job["status"], "completed", "{job}");
    assert_eq!(job["audit_requests_sent"], 3, "{job}");
    assert!(job["audit_check_coverage"].as_array().unwrap().iter().any(|check|
        check["check_id"] == "active.reflected_html_marker"
        && check["baseline_exchange_id"] == baseline_id
        && check["finding_ids"].as_array().is_some_and(|ids| !ids.is_empty())), "{job}");
    node.shutdown();
    target.abort();
}

#[tokio::test]
async fn sitemap_selected_audit_targets_endpoint_directory_and_host() {
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = listener.local_addr().unwrap().port();
    let server_hits = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break; };
            let server_hits = Arc::clone(&server_hits);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 { return; }
                let request = String::from_utf8_lossy(&buf[..n]);
                let target = request.lines().next().unwrap().split_whitespace().nth(1).unwrap_or("/");
                server_hits.lock().unwrap().push(target.to_string());
                let path = target.split('?').next().unwrap_or("/");
                let (status, body) = match path {
                    "/" => ("200 OK", "<html><a href='/api/a?x=1&a=2&b=3&c=4&d=5&last=6'>A</a><a href='/api/b?x=2'>B</a><a href='/else/c?x=3'>C</a></html>"),
                    "/api/a" | "/api/b" | "/else/c" => ("200 OK", "<html>fixture</html>"),
                    _ => ("404 Not Found", "missing"),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });

    let token = "selected-audit-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "selected-audit".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();

    async fn wait_job(addr: std::net::SocketAddr, pid: &str, token: &str, body: &str, route: &str) -> serde_json::Value {
        let (code, response) = http_call(addr, "POST", &format!("/api/projects/{pid}/{route}"), Some(token), None, None, Some(body)).await;
        assert_eq!(code, 200, "{response}");
        let mut job: serde_json::Value = serde_json::from_str(&response).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        for _ in 0..120 {
            if job["status"] != "running" { break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, response) = http_call(addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"), Some(token), None, None, None).await;
            assert_eq!(code, 200);
            job = serde_json::from_str(&response).unwrap();
        }
        assert_eq!(job["status"], "completed", "{job}");
        job
    }

    let crawl = wait_job(
        node.api_addr, &pid, token,
        &format!(r#"{{"target":"http://127.0.0.1:{target_port}/","mode":"crawl","max_depth":1,"max_pages":24}}"#),
        "quickscan",
    ).await;
    assert_eq!(crawl["findings_count"], 0);
    assert_eq!(crawl["passive_responses_submitted"], 0);
    assert_eq!(crawl["passive_check_coverage"], serde_json::json!([]));
    let (code, tree_body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"), Some(token), None, None, None).await;
    assert_eq!(code, 200);
    let tree: serde_json::Value = serde_json::from_str(&tree_body).unwrap();
    let host = &tree["roots"][0];
    assert_eq!(host["kind"], "host");
    let directory = host["children"].as_array().unwrap().iter().find(|n| n["path"] == "/api").unwrap();
    assert_eq!(directory["kind"], "directory");
    let endpoint = directory["children"].as_array().unwrap().iter().find(|n| n["path"] == "/api/a").unwrap();
    let make_audit_body = |id: &str, level: &str| serde_json::json!({
        "node_id": id, "audit_level": level, "requests_per_second": 100.0,
    }).to_string();

    let hits_after_crawl = hits.lock().unwrap().len();
    let dir_job = wait_job(node.api_addr, &pid, token,
        &make_audit_body(directory["id"].as_str().unwrap(), "passive"), "sitemap/audit").await;
    assert_eq!(dir_job["operation"], "selected_audit");
    assert_eq!(dir_job["audit_items_total"], 2);
    assert_eq!(dir_job["audit_items_done"], 2);
    assert_eq!(dir_job["passive_responses_submitted"], 2);
    assert_eq!(dir_job["passive_check_coverage"].as_array().unwrap().len(), 2);
    assert!(dir_job["passive_check_coverage"].as_array().unwrap().iter().all(|row| row["responses_inspected"] == 2));
    for row in dir_job["passive_check_coverage"].as_array().unwrap() {
        let recent = row["recent_responses"].as_array().unwrap();
        assert_eq!(recent.len(), 2, "{dir_job}");
        assert_eq!(row["responses_omitted"], 0);
        assert_ne!(recent[0]["exchange_id"], recent[1]["exchange_id"]);
        for sample in recent {
            let eid = sample["exchange_id"].as_str().unwrap();
            let saved = node.runtime.store.get_exchange(&pid, eid).unwrap().unwrap();
            assert!(saved.summary.path.starts_with("/api/"), "{eid}");
        }
    }
    assert_eq!(dir_job["audit_requests_sent"], 0);
    assert!(dir_job["findings_count"].as_u64().unwrap() > 0);
    assert_eq!(hits.lock().unwrap().len(), hits_after_crawl, "passive audit sent target traffic");

    let endpoint_job = wait_job(node.api_addr, &pid, token,
        &make_audit_body(endpoint["id"].as_str().unwrap(), "basic_active"), "sitemap/audit").await;
    assert_eq!(endpoint_job["audit_items_total"], 1);
    assert_eq!(endpoint_job["audit_requests_sent"], 18);
    let observed = hits.lock().unwrap();
    assert_eq!(observed.len(), hits_after_crawl + 18);
    assert_eq!(observed.iter().filter(|path| path.starts_with("/api/a?")).count(), 19);
    drop(observed);
    let extended_job = wait_job(node.api_addr, &pid, token,
        &make_audit_body(endpoint["id"].as_str().unwrap(), "extended_active"), "sitemap/audit").await;
    assert_eq!(extended_job["audit_items_total"], 1);
    assert_eq!(extended_job["audit_requests_sent"], 30, "{extended_job}");
    let last_field = extended_job["audit_check_coverage"].as_array().unwrap().iter()
        .find(|check| check["check_id"] == "active.reflected_html_marker"
            && check["insertion_point"] == "query:last").unwrap();
    assert_eq!(last_field["status"], "completed", "{extended_job}");
    assert_eq!(last_field["probe_exchange_ids"].as_array().unwrap().len(), 1);
    assert_eq!(hits.lock().unwrap().len(), hits_after_crawl + 48);

    let (scope_code, scope_body) = http_call(
        node.api_addr, "POST", &format!("/api/projects/{pid}/scope"), Some(token), None, None,
        Some(r#"{"rule_type":"exclude","host_pattern":"127.0.0.1","path_pattern":"/else*","enabled":true}"#),
    ).await;
    assert_eq!(scope_code, 200, "{scope_body}");
    let host_job = wait_job(node.api_addr, &pid, token,
        &make_audit_body(host["id"].as_str().unwrap(), "passive"), "sitemap/audit").await;
    assert_eq!(host_job["audit_items_total"].as_u64().unwrap(), crawl["pages_crawled"].as_u64().unwrap() - 1);
    assert_eq!(host_job["audit_requests_sent"], 0);

    let (bad_code, _) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/sitemap/audit"),
        Some(token), None, None, Some(&make_audit_body("http://other.invalid:80/", "passive"))).await;
    assert_eq!(bad_code, 404);
    let (rate_code, _) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/sitemap/audit"),
        Some(token), None, None, Some(&serde_json::json!({
            "node_id": endpoint["id"], "audit_level": "basic_active", "requests_per_second": 0,
        }).to_string())).await;
    assert_eq!(rate_code, 400);

    node.shutdown();
    server.abort();
}

#[tokio::test]
async fn sitemap_branch_crawl_seeds_recorded_gets_and_stays_in_selected_tree() {
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = listener.local_addr().unwrap().port();
    let server_hits = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break; };
            let hits = Arc::clone(&server_hits);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 { return; }
                let request = String::from_utf8_lossy(&buf[..n]);
                let path = request.lines().next().unwrap().split_whitespace().nth(1).unwrap_or("/").to_string();
                hits.lock().unwrap().push(path.clone());
                let body = match path.as_str() {
                    "/area" => "<a href='/outside'>outside</a>",
                    "/area/one" => "<a href='/area/new'>new</a><a href='/outside'>outside</a>",
                    "/area/two" => "two",
                    "/area/new" => "new",
                    "/area/js" => "<html><script>fetch('/' + 'area/dynamic'); fetch('/outside')</script></html>",
                    "/area/dynamic" => "dynamic",
                    _ => "outside",
                };
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let token = "branch-crawl-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "branch-crawl".into(), no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();

    async fn run_job(node: &RunningNode, pid: &str, token: &str, route: &str, body: serde_json::Value) -> serde_json::Value {
        let (code, response) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/{route}"), Some(token), None, None, Some(&body.to_string())).await;
        assert_eq!(code, 200, "{response}");
        let mut job: serde_json::Value = serde_json::from_str(&response).unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
        while job["status"] == "running" && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (code, response) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/quickscan/{id}"), Some(token), None, None, None).await;
            assert_eq!(code, 200, "{response}");
            job = serde_json::from_str(&response).unwrap();
        }
        assert_eq!(job["status"], "completed", "branch crawl exceeded 90-second deadline or failed: {job}");
        job
    }
    let (code, response) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/quickscan"),
        Some(token), None, None, Some(&serde_json::json!({
            "target": format!("http://127.0.0.1:{target_port}/area/one"),
            "mode": "crawl", "max_depth": 9,
        }).to_string())).await;
    assert_eq!(code, 400, "{response}");
    assert!(response.contains("max_depth must be between 0 and 8"));
    assert!(node.runtime.store.list_scope_rules(&pid).unwrap().is_empty());
    assert!(node.runtime.quickscan.list_jobs(&pid).is_empty());
    assert!(hits.lock().unwrap().is_empty());
    for path in ["/area/one", "/area/two"] {
        run_job(&node, &pid, token, "quickscan", serde_json::json!({
            "target": format!("http://127.0.0.1:{target_port}{path}"),
            "mode": "crawl", "max_pages": 1, "max_depth": 0,
        })).await;
    }
    let (code, response) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/sitemap"), Some(token), None, None, None).await;
    assert_eq!(code, 200, "{response}");
    let tree: serde_json::Value = serde_json::from_str(&response).unwrap();
    let directory = tree["roots"][0]["children"].as_array().unwrap().iter()
        .find(|n| n["path"] == "/area").unwrap();
    let directory_id = directory["id"].as_str().unwrap();
    let before = hits.lock().unwrap().clone();
    let jobs = node.runtime.quickscan.list_jobs(&pid).len();
    for engine in ["static", "browser"] {
        let (code, response) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/sitemap/crawl"),
            Some(token), None, None, Some(&serde_json::json!({
                "node_id": directory_id, "max_depth": 9, "engine": engine,
            }).to_string())).await;
        assert_eq!(code, 400, "{response}");
        assert!(response.contains("max_depth must be between 0 and 8"));
    }
    assert_eq!(node.runtime.quickscan.list_jobs(&pid).len(), jobs);
    assert_eq!(*hits.lock().unwrap(), before);
    hits.lock().unwrap().clear();
    let job = run_job(&node, &pid, token, "sitemap/crawl", serde_json::json!({
        "node_id": directory_id, "mode": "crawl", "max_pages": 10,
        "max_depth": 8, "requests_per_second": 100.0,
    })).await;
    assert_eq!(job["max_depth"], 8);
    assert_eq!(job["branch_path_prefix"], "/area");
    assert_eq!(job["audit_requests_sent"], 0);
    let observed = hits.lock().unwrap().clone();
    for path in ["/area", "/area/one", "/area/two", "/area/new"] {
        assert!(observed.iter().any(|hit| hit == path), "missing {path}: {observed:?}");
    }
    assert!(observed.iter().all(|hit| hit.starts_with("/area")), "{observed:?}");
    assert_eq!(observed.len(), 4, "{observed:?}");

    hits.lock().unwrap().clear();
    let audit_job = run_job(&node, &pid, token, "sitemap/crawl", serde_json::json!({
        "node_id": directory_id, "mode": "crawl_and_audit", "audit_level": "passive",
        "max_pages": 10, "max_depth": 2, "requests_per_second": 100.0,
    })).await;
    assert_eq!(audit_job["mode"], "crawl_and_audit");
    assert_eq!(audit_job["audit_level"], "passive");
    assert_eq!(audit_job["audit_requests_sent"], 0);
    assert!(hits.lock().unwrap().iter().all(|hit| hit.starts_with("/area")));

    // Browser coverage requires a local Chrome executable. Match the
    // production resolver so Linux ARM64 release runners without Chrome still
    // exercise the static branch and API validation below.
    let chrome_available = if let Some(path) = std::env::var_os("SPIDERTRON_CHROME") {
        std::path::PathBuf::from(path).is_file()
    } else {
        let names: &[&str] = if cfg!(windows) { &["chrome.exe", "chromium.exe"] }
            else { &["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"] };
        let in_path = std::env::var_os("PATH").is_some_and(|path|
            std::env::split_paths(&path).any(|dir|
                names.iter().any(|name| dir.join(name).is_file())));
        let known: &[&str] = if cfg!(target_os = "macos") {
            &["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
        } else if cfg!(windows) {
            &["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
              "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe"]
        } else { &[] };
        in_path || known.iter().any(|path| std::path::Path::new(path).is_file())
    };
    if chrome_available {
        run_job(&node, &pid, token, "quickscan", serde_json::json!({
            "target": format!("http://127.0.0.1:{target_port}/area/js"),
            "mode": "crawl", "max_pages": 1, "max_depth": 0,
        })).await;
        hits.lock().unwrap().clear();
        let browser_job = run_job(&node, &pid, token, "sitemap/crawl", serde_json::json!({
            "node_id": directory_id, "mode": "crawl_and_audit", "engine": "browser",
            "audit_level": "passive", "max_pages": 10, "max_depth": 2,
            "requests_per_second": 100.0,
        })).await;
        assert_eq!(browser_job["engine"], "browser");
        assert!(browser_job["passive_responses_submitted"].as_u64().unwrap() > 0);
        assert!(browser_job["browser_requests_blocked"].as_u64().unwrap() > 0);
        let browser_hits = hits.lock().unwrap().clone();
        assert!(browser_hits.iter().any(|hit| hit == "/area/js"), "{browser_hits:?}");
        assert!(browser_hits.iter().any(|hit| hit == "/area/dynamic"), "{browser_hits:?}");
        assert!(browser_hits.iter().all(|hit| hit.starts_with("/area")), "{browser_hits:?}");
    }

    let (code, _) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/sitemap/crawl"),
        Some(token), None, None, Some(&serde_json::json!({"node_id":"http://other.invalid:80/"}).to_string())).await;
    assert_eq!(code, 404);
    let (code, _) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/sitemap/crawl"),
        Some(token), None, None, Some(&serde_json::json!({
            "node_id": directory_id, "allow_state_changing": true,
        }).to_string())).await;
    assert_eq!(code, 400);
    node.shutdown();
    server.abort();
}

#[tokio::test]
async fn par05_inspector_span_edit_smart_decode_and_comparer_api() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    let token = "par05-token";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.to_string()),
        upstream_proxy: None,
        default_project_name: "par05-proj".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();

    // 1. Smart decode & re-encode nested payload (URL -> Base64 -> Gzip -> JSON)
    let inner = br#"{"user":"alice","admin":false}"#;
    let gz = spidertron_core::codec::apply_single(inner, &spidertron_core::codec::CodecOp::GzipCompress).unwrap();
    let b64 = spidertron_core::codec::apply_single(&gz, &spidertron_core::codec::CodecOp::Base64Encode).unwrap();
    let url = spidertron_core::codec::apply_single(&b64, &spidertron_core::codec::CodecOp::UrlEncode).unwrap();

    let (sd_code, sd_body) = http_call(
        node.api_addr,
        "POST",
        "/api/decoder/smart-decode",
        Some(token),
        None,
        None,
        Some(&serde_json::json!({ "input_text": String::from_utf8(url).unwrap() }).to_string()),
    )
    .await;
    assert_eq!(sd_code, 200, "sd_body={sd_body}");
    let sd: serde_json::Value = serde_json::from_str(&sd_body).unwrap();
    assert_eq!(sd["layers"].as_array().unwrap().len(), 3);
    assert_eq!(sd["final_text"], r#"{"user":"alice","admin":false}"#);

    let (re_code, re_body) = http_call(
        node.api_addr,
        "POST",
        "/api/decoder/reencode",
        Some(token),
        None,
        None,
        Some(
            &serde_json::json!({
                "input_text": r#"{"user":"alice","admin":true}"#,
                "encode_ops": sd["reverse_ops"]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(re_code, 200, "re_body={re_body}");
    let re: serde_json::Value = serde_json::from_str(&re_body).unwrap();
    assert!(!re["output_text"].as_str().unwrap().is_empty());

    // 2. Inspector parse + byte-exact span edit preserving raw binary header bytes untouched
    let mut raw_req = Vec::new();
    raw_req.extend_from_slice(b"POST /profile?tab=info HTTP/1.1\r\n");
    raw_req.extend_from_slice(b"Host: app.local\r\n");
    raw_req.extend_from_slice(b"X-Bin: ");
    raw_req.extend_from_slice(&[0xff, 0x00, 0xfe]);
    raw_req.extend_from_slice(b"\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"role\":\"member\"}");

    let (ip_code, ip_body) = http_call(
        node.api_addr,
        "POST",
        "/api/inspector/parse",
        Some(token),
        None,
        None,
        Some(&serde_json::json!({ "raw_base64": STANDARD.encode(&raw_req) }).to_string()),
    )
    .await;
    assert_eq!(ip_code, 200, "ip_body={ip_body}");
    let inspected: serde_json::Value = serde_json::from_str(&ip_body).unwrap();
    assert_eq!(inspected["has_binary_bytes"], true);
    let role_span = inspected["json_fields"][0]["span"].clone();

    let (ie_code, ie_body) = http_call(
        node.api_addr,
        "POST",
        "/api/inspector/edit",
        Some(token),
        None,
        None,
        Some(
            &serde_json::json!({
                "raw_base64": STANDARD.encode(&raw_req),
                "span": role_span,
                "replacement_text": "owner",
                "json_escape_string": true,
                "auto_content_length": true
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(ie_code, 200, "ie_body={ie_body}");
    let edited: serde_json::Value = serde_json::from_str(&ie_body).unwrap();
    let edited_bytes = STANDARD.decode(edited["raw_base64"].as_str().unwrap()).unwrap();
    assert!(edited_bytes.windows(3).any(|w| w == [0xff, 0x00, 0xfe]));
    assert!(String::from_utf8_lossy(&edited_bytes).contains(r#"{"role":"owner"}"#));

    // Invalid out-of-bounds span returns 400 cleanly
    let (bad_code, _) = http_call(
        node.api_addr,
        "POST",
        "/api/inspector/edit",
        Some(token),
        None,
        None,
        Some(
            &serde_json::json!({
                "raw_base64": STANDARD.encode(&raw_req),
                "span": { "start": 0, "end": 99999 },
                "replacement_text": "bad"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(bad_code, 400);

    // 3. Comparer API with volatile-header masking (preserving original SHA-256)
    let left_resp = "HTTP/1.1 200 OK\r\nDate: Mon, 01 Jan 2026 00:00:00 GMT\r\nX-Request-Id: abc\r\n\r\n{\"ok\":true}";
    let right_resp = "HTTP/1.1 200 OK\r\nDate: Tue, 02 Jan 2026 00:00:00 GMT\r\nX-Request-Id: def\r\n\r\n{\"ok\":true}";
    let (cmp_code, cmp_body) = http_call(
        node.api_addr,
        "POST",
        "/api/compare",
        Some(token),
        None,
        None,
        Some(
            &serde_json::json!({
                "left_text": left_resp,
                "right_text": right_resp,
                "mode": "word",
                "mask": { "mask_volatile_headers": true }
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(cmp_code, 200, "cmp_body={cmp_body}");
    let cmp: serde_json::Value = serde_json::from_str(&cmp_body).unwrap();
    assert_eq!(cmp["identical"], false);
    assert_eq!(cmp["identical_after_masking"], true);
    assert_ne!(cmp["left_sha256"], cmp["right_sha256"]);

    node.shutdown();
}

#[tokio::test]
async fn par02_routing_listeners_and_ca_api() {
    let token = "par02-api-token";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "par02-api".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();

    // 1. Unsupported SOCKS4 route rejected with 400
    let (bad_code, bad_body) = http_call(
        node.api_addr,
        "PUT",
        &format!("/api/projects/{pid}/routing"),
        Some(token),
        None,
        None,
        Some(
            r#"{"routes":[{"id":"r1","name":"s4","enabled":true,"priority":1,"host_pattern":"*","kind":"socks4","proxy_host":"127.0.0.1","proxy_port":1080}]}"#,
        ),
    )
    .await;
    assert_eq!(bad_code, 400, "bad_body={bad_body}");
    assert!(bad_body.contains("SOCKS4"));

    // 2. Valid authenticated route stores secret and returns redacted view on GET
    let (ok_code, ok_body) = http_call(
        node.api_addr,
        "PUT",
        &format!("/api/projects/{pid}/routing"),
        Some(token),
        None,
        None,
        Some(
            r#"{"routes":[{"id":"r1","name":"socks","enabled":true,"priority":1,"host_pattern":"*.corp","kind":"socks5","proxy_host":"127.0.0.1","proxy_port":1080,"proxy_auth_mode":"basic","proxy_username":"op","proxy_password":"topsecret"}],"dns_overrides":[{"host_pattern":"api.corp","connect_ip":"127.0.0.1","enabled":true}]}"#,
        ),
    )
    .await;
    assert_eq!(ok_code, 200, "ok_body={ok_body}");
    assert!(ok_body.contains("<REDACTED>"));
    assert!(!ok_body.contains("topsecret"));

    // 3. Multi-listener add, list, and stop
    let (add_l_code, add_l_body) = http_call(
        node.api_addr,
        "POST",
        "/api/listeners",
        Some(token),
        None,
        None,
        Some(r#"{"name":"Extra Redirect","listen_addr":"127.0.0.1:0","invisible_mode":true,"redirect_host":"127.0.0.1","redirect_port":8080,"redirect_tls":false}"#),
    )
    .await;
    assert_eq!(add_l_code, 200, "add_l_body={add_l_body}");
    let added: serde_json::Value = serde_json::from_str(&add_l_body).unwrap();
    let lid = added["id"].as_str().unwrap().to_string();

    let (ls_code, ls_body) = http_call(
        node.api_addr,
        "GET",
        "/api/listeners",
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(ls_code, 200);
    let ls: Vec<serde_json::Value> = serde_json::from_str(&ls_body).unwrap();
    assert_eq!(ls.len(), 2);

    let (del_code, _) = http_call(
        node.api_addr,
        "DELETE",
        &format!("/api/listeners/{lid}"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(del_code, 200);

    // 4. CA info + live CA rotation changes SHA-256 fingerprint
    let (ci1_code, ci1_body) = http_call(node.api_addr, "GET", "/api/ca/info", Some(token), None, None, None).await;
    assert_eq!(ci1_code, 200);
    let ci1: serde_json::Value = serde_json::from_str(&ci1_body).unwrap();
    let (rot_code, rot_body) = http_call(node.api_addr, "POST", "/api/ca/rotate", Some(token), None, None, Some("{}")).await;
    assert_eq!(rot_code, 200);
    let ci2: serde_json::Value = serde_json::from_str(&rot_body).unwrap();
    assert_ne!(ci1["sha256_fingerprint"], ci2["sha256_fingerprint"]);

    node.shutdown();
}

async fn http_call_with_headers(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, Vec<(String, String)>, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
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
    (
        parsed.status_code,
        parsed
            .headers
            .into_iter()
            .map(|h| (h.name, h.value))
            .collect(),
        String::from_utf8_lossy(&decoded).to_string(),
    )
}

#[tokio::test]
async fn par28_scoped_tokens_event_cursor_reconnect_idempotency_and_version_negotiation() {
    use spidertron_core::ws::WsFrame;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Simple loopback echo target for replay/fuzz
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let target_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = target.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let body = format!("echo:{line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let root_token = "par28-root-admin";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(root_token.into()),
        upstream_proxy: None,
        default_project_name: "proj-a".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();

    // 1. API version negotiation (`X-Spidertron-API-Version`)
    let (v_ok, v_hdrs, v_body) = http_call_with_headers(
        node.api_addr,
        "GET",
        "/api/status",
        &[
            ("Authorization", &format!("Bearer {root_token}")),
            ("X-Spidertron-API-Version", "1"),
        ],
        None,
    )
    .await;
    assert_eq!(v_ok, 200);
    assert!(v_hdrs
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("x-spidertron-api-version") && v == "1"));
    let st_json: serde_json::Value = serde_json::from_str(&v_body).unwrap();
    assert_eq!(st_json["api_version"], "1");
    assert_eq!(st_json["authenticated_principal"], "root-admin");
    let pid_a = st_json["active_project_id"].as_str().unwrap().to_string();

    let (v_bad, _, v_bad_body) = http_call_with_headers(
        node.api_addr,
        "GET",
        "/api/status",
        &[
            ("Authorization", &format!("Bearer {root_token}")),
            ("X-Spidertron-API-Version", "99"),
        ],
        None,
    )
    .await;
    assert_eq!(v_bad, 426);
    let v_bad_json: serde_json::Value = serde_json::from_str(&v_bad_body).unwrap();
    assert_eq!(v_bad_json["code"], "api_version_mismatch");

    // Create second project `proj-b` for cross-project isolation tests
    let (pb_code, pb_body) = http_call(
        node.api_addr,
        "POST",
        "/api/projects",
        Some(root_token),
        Some("admin-op"),
        None,
        Some(r#"{"name":"proj-b","description":"Isolated project","activate":false}"#),
    )
    .await;
    assert_eq!(pb_code, 200);
    let pid_b = serde_json::from_str::<serde_json::Value>(&pb_body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Create scoped credentials: `read_only` (proj_a only) and `request_gen` (proj_a only)
    let (ro_code, ro_body) = http_call(
        node.api_addr,
        "POST",
        "/api/tokens",
        Some(root_token),
        Some("admin-op"),
        None,
        Some(&format!(
            r#"{{"name":"Auditor A","principal":"auditor-alice","role":"read_only","project_ids":["{pid_a}"]}}"#
        )),
    )
    .await;
    assert_eq!(ro_code, 200, "ro_body={ro_body}");
    let ro_json: serde_json::Value = serde_json::from_str(&ro_body).unwrap();
    let ro_tok = ro_json["token"].as_str().unwrap().to_string();

    let (rg_code, rg_body) = http_call(
        node.api_addr,
        "POST",
        "/api/tokens",
        Some(root_token),
        Some("admin-op"),
        None,
        Some(&format!(
            r#"{{"name":"Bot A","principal":"bot-bob","role":"request_gen","project_ids":["{pid_a}"]}}"#
        )),
    )
    .await;
    assert_eq!(rg_code, 200, "rg_body={rg_body}");
    let rg_json: serde_json::Value = serde_json::from_str(&rg_body).unwrap();
    let rg_tok = rg_json["token"].as_str().unwrap().to_string();
    let rg_id = rg_json["credential"]["id"].as_str().unwrap().to_string();

    // `read_only` can read proj_a and sees ONLY proj_a in `/api/projects`
    let (lp_code, lp_body) = http_call(
        node.api_addr,
        "GET",
        "/api/projects",
        Some(&ro_tok),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(lp_code, 200);
    let lp_json: serde_json::Value = serde_json::from_str(&lp_body).unwrap();
    let vis_projs = lp_json["projects"].as_array().unwrap();
    assert_eq!(vis_projs.len(), 1);
    assert_eq!(vis_projs[0]["id"], pid_a);

    // `read_only` denied cross-project read (403 project_forbidden) and proj_a mutation (403 insufficient_role)
    let (cp_code, cp_body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid_b}/exchanges"),
        Some(&ro_tok),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(cp_code, 403);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&cp_body).unwrap()["code"], "project_forbidden");

    let (rm_code, rm_body) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid_a}/replay/oneshot"),
        Some(&ro_tok),
        None,
        None,
        Some(&format!(
            r#"{{"target_host":"127.0.0.1","target_port":{target_port},"use_tls":false,"raw_request_text":"GET /no HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"}}"#
        )),
    )
    .await;
    assert_eq!(rm_code, 403);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&rm_body).unwrap()["code"], "insufficient_role");

    // Record cursor BEFORE `request_gen` sends traffic in proj_a and root sends traffic in proj_b
    let (ev0_code, ev0_body) = http_call(
        node.api_addr,
        "GET",
        "/api/events?since=0&limit=100",
        Some(&ro_tok),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(ev0_code, 200);
    let cursor0 = serde_json::from_str::<serde_json::Value>(&ev0_body).unwrap()["latest_seq"]
        .as_u64()
        .unwrap();

    // `request_gen` CAN replay in proj_a, and unforgeable `authenticated_principal` ("bot-bob")
    // is recorded alongside caller-supplied `X-Spidertron-Actor` ("decoy-label")!
    let (rep_code, rep_body) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid_a}/replay/oneshot"),
        Some(&rg_tok),
        Some("decoy-label"),
        None,
        Some(&format!(
            r#"{{"target_host":"127.0.0.1","target_port":{target_port},"use_tls":false,"raw_request_text":"GET /from-bot-a HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"}}"#
        )),
    )
    .await;
    assert_eq!(rep_code, 200, "rep_body={rep_body}");

    // `request_gen` denied admin mutations (`PUT /routing`, `POST /api/tokens`) and cross-project replay
    let (adm_deny, adm_body) = http_call(
        node.api_addr,
        "PUT",
        &format!("/api/projects/{pid_a}/routing"),
        Some(&rg_tok),
        None,
        None,
        Some("{}"),
    )
    .await;
    assert_eq!(adm_deny, 403);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&adm_body).unwrap()["code"], "insufficient_role");

    let (tok_deny, _) = http_call(
        node.api_addr,
        "POST",
        "/api/tokens",
        Some(&rg_tok),
        None,
        None,
        Some(r#"{"principal":"evil","role":"admin"}"#),
    )
    .await;
    assert_eq!(tok_deny, 403);

    // Check actions audit ledger for unforgeable `authenticated_principal` lineage
    let (act_code, act_body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid_a}/actions"),
        Some(&ro_tok),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(act_code, 200);
    let actions: Vec<serde_json::Value> = serde_json::from_str(&act_body).unwrap();
    let replay_act = actions
        .iter()
        .find(|a| a["action_type"] == "replay.oneshot")
        .expect("replay.oneshot action recorded");
    assert_eq!(replay_act["actor_name"], "decoy-label");
    assert_eq!(replay_act["details"]["authenticated_principal"], "bot-bob");
    assert_eq!(replay_act["details"]["authenticated_role"], "request_gen");

    // Root admin emits traffic in `proj-b` so we can prove project-scoped events never leak to `ro_tok`
    let (rep_b_code, _) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid_b}/replay/oneshot"),
        Some(root_token),
        Some("admin-op"),
        None,
        Some(&format!(
            r#"{{"target_host":"127.0.0.1","target_port":{target_port},"use_tls":false,"raw_request_text":"GET /secret-proj-b HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"}}"#
        )),
    )
    .await;
    assert_eq!(rep_b_code, 200);

    // 3. Event cursor replay recovers missed proj_a events without leaking proj_b!
    let (ev1_code, ev1_body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/events?since={cursor0}&limit=100"),
        Some(&ro_tok),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(ev1_code, 200);
    let ev1: serde_json::Value = serde_json::from_str(&ev1_body).unwrap();
    assert_eq!(ev1["resync_required"], false);
    let ev_list = ev1["events"].as_array().unwrap();
    assert!(ev_list.len() >= 2, "expected missed replay + action events: {ev1}");
    assert!(
        !ev1_body.contains("/secret-proj-b"),
        "project-scoped event stream leaked proj_b traffic!"
    );
    assert!(ev1_body.contains("/from-bot-a"));

    // Verify WebSocket `/api/ws?token=...&since=<cursor0>` replays missed events over live WS!
    {
        let mut ws_stream = TcpStream::connect(node.api_addr).await.unwrap();
        let ws_req = format!(
            "GET /api/ws?token={ro_tok}&since={cursor0} HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n",
            node.api_addr
        );
        ws_stream.write_all(ws_req.as_bytes()).await.unwrap();
        let mut hdr_buf = Vec::new();
        let mut b = [0u8; 1];
        while !hdr_buf.ends_with(b"\r\n\r\n") {
            ws_stream.read_exact(&mut b).await.unwrap();
            hdr_buf.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&hdr_buf).starts_with("HTTP/1.1 101"));
        let mut ws_buf = Vec::new();
        let frame = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let mut chunk = [0u8; 4096];
            loop {
                if let Ok((f, _)) = WsFrame::decode(&ws_buf) {
                    return f;
                }
                let n = ws_stream.read(&mut chunk).await.unwrap();
                assert!(n > 0, "unexpected EOF waiting for WS event frame");
                ws_buf.extend_from_slice(&chunk[..n]);
            }
        })
        .await
        .unwrap();
        let msg: serde_json::Value = serde_json::from_slice(&frame.payload).unwrap();
        assert!(msg["seq"].as_u64().unwrap() > cursor0);
    }

    // Shrink ring buffer capacity to 2, emit 4 events, and prove `resync_required == true`!
    node.runtime.event_log.set_capacity(2);
    for i in 0..4 {
        let _ = http_call(
            node.api_addr,
            "POST",
            &format!("/api/projects/{pid_a}/replay/oneshot"),
            Some(&rg_tok),
            Some("bot"),
            None,
            Some(&format!(
                r#"{{"target_host":"127.0.0.1","target_port":{target_port},"use_tls":false,"raw_request_text":"GET /ev-{i} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"}}"#
            )),
        )
        .await;
    }
    let (ev_lag_code, ev_lag_body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/events?since={cursor0}&limit=100"),
        Some(&ro_tok),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(ev_lag_code, 200);
    let ev_lag: serde_json::Value = serde_json::from_str(&ev_lag_body).unwrap();
    assert_eq!(ev_lag["resync_required"], true, "ev_lag={ev_lag}");

    // 4. Idempotency-Key deduplicates identical fuzz starts & rejects parameter conflicts (409)
    let fuzz_body_1 = format!(
        r#"{{"name":"idem-job","target_host":"127.0.0.1","target_port":{target_port},"use_tls":false,"attack_mode":"sniper","template_text":"GET /idem?x=§1§ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n","payload_sets":[["a","b"]],"concurrency":1}}"#
    );
    let (f1_code, _, f1_body) = http_call_with_headers(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid_a}/fuzz"),
        &[
            ("Authorization", &format!("Bearer {rg_tok}")),
            ("Idempotency-Key", "unique-fuzz-key-42"),
        ],
        Some(&fuzz_body_1),
    )
    .await;
    assert_eq!(f1_code, 200, "f1_body={f1_body}");
    let f1_id = serde_json::from_str::<serde_json::Value>(&f1_body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (f2_code, _, f2_body) = http_call_with_headers(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid_a}/fuzz"),
        &[
            ("Authorization", &format!("Bearer {rg_tok}")),
            ("Idempotency-Key", "unique-fuzz-key-42"),
        ],
        Some(&fuzz_body_1),
    )
    .await;
    assert_eq!(f2_code, 200);
    let f2_id = serde_json::from_str::<serde_json::Value>(&f2_body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(f1_id, f2_id, "duplicate Idempotency-Key must return original job without duplicating");

    let fuzz_body_diff = format!(
        r#"{{"name":"idem-job","target_host":"127.0.0.1","target_port":{target_port},"use_tls":false,"attack_mode":"sniper","template_text":"GET /different?x=§1§ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n","payload_sets":[["a","b"]],"concurrency":1}}"#
    );
    let (f3_code, _, f3_body) = http_call_with_headers(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid_a}/fuzz"),
        &[
            ("Authorization", &format!("Bearer {rg_tok}")),
            ("Idempotency-Key", "unique-fuzz-key-42"),
        ],
        Some(&fuzz_body_diff),
    )
    .await;
    assert_eq!(f3_code, 409);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&f3_body).unwrap()["code"],
        "idempotency_conflict"
    );

    // 5. Credential revocation takes effect immediately (401 token_revoked)
    let (rev_code, _) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/tokens/{rg_id}/revoke"),
        Some(root_token),
        Some("admin-op"),
        None,
        Some("{}"),
    )
    .await;
    assert_eq!(rev_code, 200);

    let (after_rev_code, after_rev_body) = http_call(
        node.api_addr,
        "GET",
        "/api/status",
        Some(&rg_tok),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(after_rev_code, 401);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&after_rev_body).unwrap()["code"],
        "token_revoked"
    );

    target_task.abort();
    node.shutdown();
}

#[tokio::test]
async fn par04_httpql_saved_presets_live_parity_and_capture_policy() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let target_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = target.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let (status, ct, body) = if path.contains("admin") {
                    ("403 Forbidden", "application/json", r#"{"err":"denied"}"#)
                } else if path.ends_with(".css") {
                    ("200 OK", "text/css", "body{color:#fff}")
                } else {
                    ("200 OK", "application/json", r#"{"ok":true,"needle":"matchme"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let token = "par04-tok";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "par04-proj".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();

    let (_, st_body) = http_call(node.api_addr, "GET", "/api/status", Some(token), None, None, None).await;
    let pid = serde_json::from_str::<serde_json::Value>(&st_body).unwrap()["active_project_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Validate HTTPQL catalog & syntax diagnostics
    let (cat_code, cat_body) = http_call(node.api_addr, "GET", "/api/query/catalog", Some(token), None, None, None).await;
    assert_eq!(cat_code, 200);
    assert!(cat_body.contains("req.method") && cat_body.contains("ws.opcode"));

    let (val_bad_code, val_bad_body) = http_call(
        node.api_addr,
        "POST",
        "/api/query/validate",
        Some(token),
        None,
        None,
        Some(r#"{"query":"req.path.regex:\"[bad\""}"#),
    )
    .await;
    assert_eq!(val_bad_code, 200);
    let vb: serde_json::Value = serde_json::from_str(&val_bad_body).unwrap();
    assert_eq!(vb["valid"], false);
    assert_eq!(vb["detail"]["kind"], "invalid_regex");

    // 2. Save & list HTTPQL preset
    let preset_query = r#"(req.method.eq:"POST" OR resp.code.gte:400) AND NOT req.ext.eq:".css""#;
    let (sq_code, sq_body) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/queries"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "name": "Interesting API",
            "query": preset_query,
            "target": "http"
        }).to_string()),
    )
    .await;
    assert_eq!(sq_code, 200, "sq_body={sq_body}");

    // 3. Configure CapturePolicy excluding `.css` via proxy (while preserving failures!) + bounded queue
    let (cp_code, cp_body) = http_call(
        node.api_addr,
        "PUT",
        &format!("/api/projects/{pid}/capture"),
        Some(token),
        Some("fabian"),
        None,
        Some(
            r#"{"max_intercept_queue":32,"intercept_timeout_secs":15,"queue_overflow_action":"auto_forward","capture_rules":[{"id":"no-css","name":"Exclude CSS","enabled":true,"priority":5,"action":"exclude","httpql":"req.ext.eq:\".css\""}],"intercept_rules":[]}"#,
        ),
    )
    .await;
    assert_eq!(cp_code, 200, "cp_body={cp_body}");
    assert_eq!(node.runtime.proxy_ctx.intercept.max_queue_len(), 32);

    // Send 3 requests via Replay + 1 `.css` request via Proxy (should be excluded by capture rule!)
    let mut eids = Vec::new();
    for (method, path) in [
        ("GET", "/api/items.json"),
        ("POST", "/api/submit"),
        ("GET", "/admin/secret"),
    ] {
        let (rc, rb) = http_call(
            node.api_addr,
            "POST",
            &format!("/api/projects/{pid}/replay/oneshot"),
            Some(token),
            Some("fabian"),
            None,
            Some(&format!(
                r#"{{"target_host":"127.0.0.1","target_port":{target_port},"use_tls":false,"raw_request_text":"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"}}"#
            )),
        )
        .await;
        assert_eq!(rc, 200);
        eids.push(
            serde_json::from_str::<serde_json::Value>(&rb).unwrap()["exchange"]["id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }

    // Send a `.css` request directly through the HTTP proxy — excluded cleanly by capture rule!
    {
        let mut ps = TcpStream::connect(node.proxy_addr).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{target_port}/assets/app.css HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n"
        );
        ps.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = ps.read_to_end(&mut buf).await;
        assert!(String::from_utf8_lossy(&buf).contains("200 OK"));
    }

    // 4. Historical HTTPQL fetch + `/query/eval` live predicate MUST return the exact same set!
    let encoded_q = String::from_utf8(
        spidertron_core::codec::apply_single(
            preset_query.as_bytes(),
            &spidertron_core::codec::CodecOp::UrlEncode,
        )
        .unwrap(),
    )
    .unwrap();
    let (h_code, h_body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/exchanges?httpql={encoded_q}&sort_by=seq&sort_dir=asc"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(h_code, 200, "h_body={h_body}");
    let hist_items: Vec<serde_json::Value> = serde_json::from_str(&h_body).unwrap();
    let hist_ids: Vec<String> = hist_items
        .iter()
        .map(|x| x["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(hist_ids, vec![eids[1].clone(), eids[2].clone()]);

    let (ev_code, ev_body) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/query/eval"),
        Some(token),
        None,
        None,
        Some(&serde_json::json!({ "query": preset_query, "exchange_ids": eids }).to_string()),
    )
    .await;
    assert_eq!(ev_code, 200);
    let eval_ids: Vec<String> = serde_json::from_str::<serde_json::Value>(&ev_body).unwrap()["matched_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(hist_ids, eval_ids, "stored query and live evaluator must return identical matching set");

    // Verify excluded `.css` request was NOT stored in History
    let (_, all_body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/exchanges?limit=50"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert!(!all_body.contains("/assets/app.css"), "CSS capture exclusion rule did not suppress clean .css storage");

    // Invalid HTTPQL query returns explicit 400 `invalid_httpql` (never silently returns all rows!)
    let (bad_h_code, bad_h_body) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/exchanges?httpql=req.unknown.eq:foo"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(bad_h_code, 400);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&bad_h_body).unwrap()["code"],
        "invalid_httpql"
    );

    target_task.abort();
    node.shutdown();
}

#[tokio::test]
async fn par21_sequencer_live_collection_and_jwt_saml_inspection() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Loopback target issuing predictable sequential session cookies!
    let counter = Arc::new(AtomicU64::new(1000));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_port = listener.local_addr().unwrap().port();
    let srv = {
        let c = Arc::clone(&counter);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let c = Arc::clone(&c);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let n = c.fetch_add(1, Ordering::SeqCst);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=tok-{n}; Path=/\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        })
    };

    let token = "par21-tok";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "par21".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();
    let (_, st_body) = http_call(node.api_addr, "GET", "/api/status", Some(token), None, None, None).await;
    let pid = serde_json::from_str::<serde_json::Value>(&st_body).unwrap()["active_project_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Live Sequencer collection extracts 20 sequential cookies and classifies them as `critically_biased`
    let (sc_code, sc_body) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/tools/sequencer/collect"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "target_host": "127.0.0.1",
            "target_port": app_port,
            "use_tls": false,
            "raw_request_text": format!("GET /token HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"),
            "count": 20,
            "extractor": {
                "var_name": "sid",
                "source": { "kind": "cookie", "name": "sid" },
                "is_secret": true
            },
            "decode_mode": "raw"
        }).to_string()),
    )
    .await;
    assert_eq!(sc_code, 200, "sc_body={sc_body}");
    let sc: serde_json::Value = serde_json::from_str(&sc_body).unwrap();
    assert_eq!(sc["samples_collected"], 20);
    assert_eq!(sc["report"]["classification"], "critically_biased");
    assert_eq!(sc["report"]["sequential_numeric_detected"], true);

    // JWT inspection endpoint
    let (jwt_code, jwt_body) = http_call(
        node.api_addr,
        "POST",
        "/api/tools/jwt/inspect",
        Some(token),
        None,
        None,
        Some(r#"{"token":"eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJib2IifQ."}"#),
    )
    .await;
    assert_eq!(jwt_code, 200);
    let jwt_v: serde_json::Value = serde_json::from_str(&jwt_body).unwrap();
    assert_eq!(jwt_v["format_valid"], true);
    assert_eq!(jwt_v["alg"], "none");

    srv.abort();
    node.shutdown();
}

#[tokio::test]
async fn par22_manual_findings_collections_redacted_exports_and_sarif_parity() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = target.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nServer: LeakyServer/2.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let token = "par22-tok";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "par22-app".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();
    let (_, st_body) = http_call(node.api_addr, "GET", "/api/status", Some(token), None, None, None).await;
    let pid = serde_json::from_str::<serde_json::Value>(&st_body).unwrap()["active_project_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Send authenticated request with secret Authorization header -> triggers passive banner finding + stores raw exchange
    let (rc, rb) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/replay/oneshot"),
        Some(token),
        Some("fabian"),
        None,
        Some(&format!(
            r#"{{"target_host":"127.0.0.1","target_port":{target_port},"use_tls":false,"raw_request_text":"GET /vault HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nAuthorization: Bearer LIVE-TOP-SECRET-KEY\r\nConnection: close\r\n\r\n"}}"#
        )),
    )
    .await;
    assert_eq!(rc, 200);
    let eid = serde_json::from_str::<serde_json::Value>(&rb).unwrap()["exchange"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Create a manual finding linked to that exchange
    let (mf_code, mf_body) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/findings"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "title": "Manual IDOR on /vault",
            "severity": "high",
            "category": "authz",
            "confidence": "confirmed",
            "description": "Cross-tenant record returned",
            "evidence": "Observed owner=bob record using Authorization: Bearer LIVE-TOP-SECRET-KEY",
            "remediation": "Enforce tenant check",
            "exchange_id": eid,
        }).to_string()),
    )
    .await;
    assert_eq!(mf_code, 200, "mf_body={mf_body}");
    let manual_fid = serde_json::from_str::<serde_json::Value>(&mf_body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Collect findings into a named collection & triage manual finding -> confirmed -> fixed -> reopened
    let (col_code, col_body) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/findings/collections"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "id": "",
            "project_id": pid,
            "name": "Q4 Pentest Pack",
            "finding_ids": [manual_fid],
            "created_at_ms": 0
        }).to_string()),
    )
    .await;
    assert_eq!(col_code, 200, "col_body={col_body}");
    let cid = serde_json::from_str::<serde_json::Value>(&col_body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (p1, _) = http_call(
        node.api_addr,
        "PATCH",
        &format!("/api/projects/{pid}/findings/{manual_fid}"),
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"status":"fixed"}"#),
    )
    .await;
    assert_eq!(p1, 200);
    let (p2, _) = http_call(
        node.api_addr,
        "PATCH",
        &format!("/api/projects/{pid}/findings/{manual_fid}"),
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"status":"open"}"#),
    )
    .await;
    assert_eq!(p2, 200);

    // Export redacted SARIF + HTML + CSV + JSON for the collection and verify cross-format parity & redaction
    for fmt in ["json", "sarif", "html", "csv"] {
        let (ec, eb) = http_call(
            node.api_addr,
            "POST",
            &format!("/api/projects/{pid}/reports/export"),
            Some(token),
            Some("fabian"),
            None,
            Some(&serde_json::json!({
                "format": fmt,
                "collection_id": cid,
                "redact": true
            }).to_string()),
        )
        .await;
        assert_eq!(ec, 200, "fmt={fmt} eb={eb}");
        let ev: serde_json::Value = serde_json::from_str(&eb).unwrap();
        let content = ev["content"].as_str().unwrap();
        assert_eq!(ev["findings_count"], 1);
        assert_eq!(ev["redacted"], true);
        assert!(ev["redactions_applied"].as_u64().unwrap() >= 1);
        assert!(content.contains(&manual_fid), "fmt={fmt} missing finding id");
        assert!(
            !content.contains("LIVE-TOP-SECRET-KEY"),
            "fmt={fmt} leaked redacted secret!"
        );
    }

    // Stored original exchange MUST STILL retain exact unredacted bytes!
    let (orig_c, orig_b) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/exchanges/{eid}"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(orig_c, 200);
    assert!(orig_b.contains("LIVE-TOP-SECRET-KEY"), "redacted export must never mutate stored original");

    srv.abort();
    node.shutdown();
}

#[tokio::test]
async fn par26_archive_roundtrip_har_burp_xml_and_corrupt_rejection() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = srv_listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = srv_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 5\r\n\r\n\x00\xffok!";
                let _ = s.write_all(resp).await;
            });
        }
    });

    let token = "par26-test-token";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "par26-app".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();

    let (_, st_body) = http_call(node.api_addr, "GET", "/api/status", Some(token), None, None, None).await;
    let pid = serde_json::from_str::<serde_json::Value>(&st_body).unwrap()["active_project_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Add a scope rule, send a binary request with secret auth header, and record a manual finding
    let _ = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/scope"),
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"rule_type":"include","host_pattern":"127.0.0.1","enabled":true,"priority":1}"#),
    )
    .await;

    let raw_req = format!(
        "POST /bin HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nAuthorization: Bearer ARCHIVE-SECRET-99\r\nContent-Length: 4\r\nConnection: close\r\n\r\n"
    );
    let mut raw_req_bytes = raw_req.into_bytes();
    raw_req_bytes.extend_from_slice(&[0x00, 0xff, 0xab, 0xcd]);
    let (rc, rb) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/replay/oneshot"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "target_host": "127.0.0.1",
            "target_port": target_port,
            "use_tls": false,
            "raw_request_base64": STANDARD.encode(&raw_req_bytes)
        }).to_string()),
    )
    .await;
    assert_eq!(rc, 200, "rb={rb}");
    let eid = serde_json::from_str::<serde_json::Value>(&rb).unwrap()["exchange"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let _ = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/findings"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "title": "Binary endpoint finding",
            "severity": "medium",
            "category": "general",
            "confidence": "confirmed",
            "description": "Captured with Bearer ARCHIVE-SECRET-99",
            "evidence": "raw binary bytes",
            "remediation": "validate",
            "exchange_id": eid
        }).to_string()),
    )
    .await;

    // 1. Export full unredacted archive & restore into a new project preserving exact binary bytes + rules + findings
    let (exp_c, exp_b) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/archive/export"),
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"redact":false}"#),
    )
    .await;
    assert_eq!(exp_c, 200, "exp_b={exp_b}");
    let exp_v: serde_json::Value = serde_json::from_str(&exp_b).unwrap();
    assert_eq!(exp_v["signature_status"], "unsigned_content_hash_only");
    let archive_json = serde_json::to_string(&exp_v["archive"]).unwrap();

    let (imp_c, imp_b) = http_call(
        node.api_addr,
        "POST",
        "/api/archive/import",
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "archive_json": archive_json,
            "target_project_name": "Restored Project"
        }).to_string()),
    )
    .await;
    assert_eq!(imp_c, 200, "imp_b={imp_b}");
    let imp_v: serde_json::Value = serde_json::from_str(&imp_b).unwrap();
    let new_pid = imp_v["project"]["id"].as_str().unwrap().to_string();
    assert_ne!(new_pid, pid);
    assert_eq!(imp_v["restored"]["exchanges"], 1);
    assert_eq!(imp_v["restored"]["scope_rules"], 1);
    assert_eq!(imp_v["restored"]["findings"], 1);

    // Verify exact binary bytes survived restoration
    let (_, list_b) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{new_pid}/exchanges"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    let restored_eid = serde_json::from_str::<serde_json::Value>(&list_b).unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, det_b) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{new_pid}/exchanges/{restored_eid}"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    let det_v: serde_json::Value = serde_json::from_str(&det_b).unwrap();
    let restored_req = STANDARD.decode(det_v["req_raw_base64"].as_str().unwrap()).unwrap();
    assert!(restored_req.ends_with(&[0x00, 0xff, 0xab, 0xcd]));
    let restored_resp = STANDARD.decode(det_v["resp_raw_base64"].as_str().unwrap()).unwrap();
    assert!(restored_resp.ends_with(b"\x00\xffok!"));

    // 2. Redacted archive strips secret while keeping source project intact
    let (red_c, red_b) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/archive/export"),
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"redact":true}"#),
    )
    .await;
    assert_eq!(red_c, 200);
    assert!(!red_b.contains("ARCHIVE-SECRET-99"));

    // 3. Tampered / conflict_policy=fail / oversized archives fail cleanly without touching source project
    let tampered = archive_json.replace("Binary endpoint finding", "Tampered");
    let (bad_c, bad_b) = http_call(
        node.api_addr,
        "POST",
        "/api/archive/import",
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({ "archive_json": tampered }).to_string()),
    )
    .await;
    assert_eq!(bad_c, 400, "tampered must fail: {bad_b}");

    let (conf_c, _) = http_call(
        node.api_addr,
        "POST",
        "/api/archive/import",
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "archive_json": archive_json,
            "target_project_name": "Restored Project",
            "conflict_policy": "fail"
        }).to_string()),
    )
    .await;
    assert_eq!(conf_c, 409, "duplicate project name with conflict_policy=fail must return 409");

    // 4. HAR 1.2 & Burp XML roundtrip + XXE rejection
    let (har_c, har_b) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/export/har"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(har_c, 200);
    let har_v: serde_json::Value = serde_json::from_str(&har_b).unwrap();
    assert_eq!(har_v["loss_report"]["lossless_raw_bytes"], false);
    let (har_imp_c, har_imp_b) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{new_pid}/import/har"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({ "content": har_v["content"] }).to_string()),
    )
    .await;
    assert_eq!(har_imp_c, 200, "har_imp={har_imp_b}");

    let (xml_c, xml_b) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/export/burp-xml"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(xml_c, 200);
    let xml_v: serde_json::Value = serde_json::from_str(&xml_b).unwrap();
    assert_eq!(xml_v["loss_report"]["lossless_raw_bytes"], true);
    let (xml_imp_c, _) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{new_pid}/import/burp-xml"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({ "content": xml_v["content"] }).to_string()),
    )
    .await;
    assert_eq!(xml_imp_c, 200);

    let (xxe_c, _) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{new_pid}/import/burp-xml"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "content": "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><items/>"
        }).to_string()),
    )
    .await;
    assert_eq!(xxe_c, 400, "XXE XML must be rejected");

    srv.abort();
    node.shutdown();
}

#[tokio::test]
async fn par20_passive_surface_extraction_and_active_discovery_filters_soft404_wildcards() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Loopback app with:
    // - `/`: HTML page containing comment, hidden input, script tag, JS API reference, and server banner
    // - `/secret-metrics`: real distinct JSON endpoint
    // - `/?debug_mode=...`: hidden query parameter returning distinct JSON body
    // - ANY other path: wildcard catch-all HTTP 200 soft-404 reflecting the requested path!
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (ct, body) = if target == "/" {
                    (
                        "text/html",
                        "<html><head><script src=\"/static/bundle.js\"></script></head><body><!-- internal build v4 --><form><input type=\"hidden\" name=\"org_id\"></form><script>fetch('/api/v2/items')</script></body></html>".to_string(),
                    )
                } else if target.starts_with("/?debug_mode=") {
                    (
                        "application/json",
                        "{\"debug\":true,\"build\":\"2026.11\",\"routes\":[\"/secret-metrics\",\"/health\"]}".to_string(),
                    )
                } else if target.starts_with("/?") {
                    (
                        "text/html",
                        "<html><body>Standard landing page</body></html>".to_string(),
                    )
                } else if target == "/secret-metrics" {
                    (
                        "application/json",
                        "{\"uptime\":99999,\"active_workers\":12,\"queue_depth\":3,\"region\":\"local\"}".to_string(),
                    )
                } else {
                    // Wildcard HTTP 200 soft-404 catch-all!
                    (
                        "text/html",
                        format!("<html><body>Sorry, route {target} does not exist in this app.</body></html>"),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nServer: DemoApp/4.2\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let token = "par20-tok";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "par20-app".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();
    let (_, st_body) = http_call(node.api_addr, "GET", "/api/status", Some(token), None, None, None).await;
    let pid = serde_json::from_str::<serde_json::Value>(&st_body).unwrap()["active_project_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Capture landing page passively
    let (rc, _) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/replay/oneshot"),
        Some(token),
        Some("fabian"),
        None,
        Some(&format!(
            r#"{{"target_host":"127.0.0.1","target_port":{target_port},"use_tls":false,"raw_request_text":"GET / HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n"}}"#
        )),
    )
    .await;
    assert_eq!(rc, 200);

    // 1. Passive surface extraction + reference locator
    let (sc, sb) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/discovery/summary"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(sc, 200, "sb={sb}");
    let sv: serde_json::Value = serde_json::from_str(&sb).unwrap();
    assert_eq!(sv["bounded_incomplete"], false);
    assert!(sv["html_comments"].as_array().unwrap().len() >= 1);
    assert!(sv["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "org_id" && p["location"] == "form_hidden"));
    assert!(sv["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["path"] == "/api/v2/items" && e["provenance"] == "passive_js_link"));
    assert!(sv["technology_hints"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h["name"] == "DemoApp/4.2" && h["is_hint"] == true));

    let (ref_c, ref_b) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/discovery/references?q=/static/bundle.js"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(ref_c, 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&ref_b).unwrap()["hits"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 2. Active discovery refuses out-of-scope target before adding explicit include scope
    let (refused_c, _) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/discovery/probe"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "target_host": "127.0.0.1",
            "target_port": target_port,
            "candidate_paths": ["/secret-metrics", "/nope-1"]
        }).to_string()),
    )
    .await;
    assert_eq!(refused_c, 403);

    // Add explicit Include scope and run active discovery against wildcard catch-all server!
    let _ = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/scope"),
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"rule_type":"include","host_pattern":"127.0.0.1","enabled":true,"priority":1}"#),
    )
    .await;

    let (pc, pb) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/discovery/probe"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "target_host": "127.0.0.1",
            "target_port": target_port,
            "base_path": "/",
            "candidate_paths": ["/secret-metrics", "/bogus-one", "/bogus-two", "/secret-metrics"],
            "candidate_params": ["debug_mode", "ignored_param"]
        }).to_string()),
    )
    .await;
    assert_eq!(pc, 200, "pb={pb}");
    let pv: serde_json::Value = serde_json::from_str(&pb).unwrap();
    assert_eq!(pv["baseline"]["wildcard_detected"], true);
    let found = pv["discovered"].as_array().unwrap();
    // Seeded `/secret-metrics` AND hidden `debug_mode` param MUST be found, while wildcard `/bogus-*` and `ignored_param` MUST be filtered!
    assert!(found.iter().any(|x| x["kind"] == "path" && x["path"] == "/secret-metrics" && x["provenance"] == "active_probe"));
    assert!(found.iter().any(|x| x["kind"] == "query_param" && x["candidate"] == "debug_mode"));
    assert!(!found.iter().any(|x| x["path"] == "/bogus-one" || x["path"] == "/bogus-two"));
    assert!(!found.iter().any(|x| x["candidate"] == "ignored_param"));
    assert!(pv["filtered_soft404_count"].as_u64().unwrap() >= 3);

    srv.abort();
    node.shutdown();
}

#[tokio::test]
async fn par12_openapi_postman_graphql_import_and_replay_materialization() {
    let token = "par12-tok";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "par12-app".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();
    let (_, st_body) = http_call(node.api_addr, "GET", "/api/status", Some(token), None, None, None).await;
    let pid = serde_json::from_str::<serde_json::Value>(&st_body).unwrap()["active_project_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Support matrix published
    let (mc, mb) = http_call(node.api_addr, "GET", "/api/specs/matrix", Some(token), None, None, None).await;
    assert_eq!(mc, 200);
    assert!(mb.contains("openapi") && mb.contains("postman") && mb.contains("graphql_introspection"));

    // Import OpenAPI 3.0 with external $ref blocked and materialize directly into Replay sessions!
    let oapi = r#"{"openapi":"3.0.3","info":{"title":"Billing"},"servers":[{"url":"https://bill.local"}],"paths":{"/invoices/{id}":{"get":{"operationId":"getInvoice","parameters":[{"name":"id","in":"path","example":"inv-7"}]}},"/bad":{"$ref":"https://evil.invalid/spec.json"}}}"#;
    let (ic, ib) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/specs/import"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "format": "openapi",
            "content": oapi,
            "save_to_replay": true
        }).to_string()),
    )
    .await;
    assert_eq!(ic, 200, "ib={ib}");
    let iv: serde_json::Value = serde_json::from_str(&ib).unwrap();
    assert_eq!(iv["created_replay_session_ids"].as_array().unwrap().len(), 1);
    assert_eq!(iv["import"]["skipped_operations"].as_array().unwrap().len(), 1);

    // Import GraphQL Introspection
    let gql = r#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query","fields":[{"name":"ping","args":[]}]}]}}}"#;
    let (gc, gb) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/specs/import"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "format": "graphql_introspection",
            "content": gql,
            "server_url": "http://127.0.0.1:9999/graphql",
            "save_to_replay": true
        }).to_string()),
    )
    .await;
    assert_eq!(gc, 200, "gb={gb}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&gb).unwrap()["created_replay_session_ids"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Verify 2 materialized Replay sessions exist in the project
    let (_, rep_b) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/replay"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&rep_b)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        2
    );

    node.shutdown();
}

#[tokio::test]
async fn par18_local_oast_callback_correlator_survives_restart_tracks_duplicates_expiry_and_project_isolation() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp_dir = std::env::temp_dir().join(format!("spdr_par18_{}", spidertron_core::attribution::new_id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("oast.db");
    let token = "par18-tok";

    // Boot #1: start OAST HTTP callback listener, create Project A & Project B, generate active + expired tokens
    let node1 = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: Some(db_path.clone()),
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "project-a".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();

    let (_, st_b) = http_call(node1.api_addr, "GET", "/api/status", Some(token), None, None, None).await;
    let pid_a = serde_json::from_str::<serde_json::Value>(&st_b).unwrap()["active_project_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (pb_c, pb_b) = http_call(
        node1.api_addr,
        "POST",
        "/api/projects",
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"name":"project-b","description":"isolated","activate":false}"#),
    )
    .await;
    assert_eq!(pb_c, 200);
    let pid_b = serde_json::from_str::<serde_json::Value>(&pb_b).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (start_c, start_b) = http_call(
        node1.api_addr,
        "POST",
        "/api/oast/start",
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"listen_addr":"127.0.0.1:0"}"#),
    )
    .await;
    assert_eq!(start_c, 200, "start_b={start_b}");
    let oast_addr: std::net::SocketAddr = serde_json::from_str::<serde_json::Value>(&start_b).unwrap()
        ["listen_addr"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let (t1_c, t1_b) = http_call(
        node1.api_addr,
        "POST",
        &format!("/api/projects/{pid_a}/oast/tokens"),
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"label":"ssrf-probe","ttl_secs":3600}"#),
    )
    .await;
    assert_eq!(t1_c, 200);
    let tok1 = serde_json::from_str::<serde_json::Value>(&t1_b).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    // Generate an already-expired token (ttl_secs = -10)
    let (t2_c, t2_b) = http_call(
        node1.api_addr,
        "POST",
        &format!("/api/projects/{pid_a}/oast/tokens"),
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"label":"expired-probe","ttl_secs":-10}"#),
    )
    .await;
    assert_eq!(t2_c, 200);
    let tok_exp = serde_json::from_str::<serde_json::Value>(&t2_b).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    // Helper to send a raw HTTP callback to the OAST listener
    let send_cb = |addr: std::net::SocketAddr, path: String| async move {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: oast-tester\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp).await;
    };

    // Send initial callback, duplicate callback, expired token callback, and unknown token callback
    send_cb(oast_addr, format!("/{tok1}?step=first")).await;
    send_cb(oast_addr, format!("/{tok1}?step=dup")).await;
    send_cb(oast_addr, format!("/{tok_exp}")).await;
    send_cb(oast_addr, "/unknown-token-zzz".into()).await;
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    // Project A sees correlated + duplicate + expired interactions; Project B sees ZERO!
    let (_, ia_b) = http_call(
        node1.api_addr,
        "GET",
        &format!("/api/projects/{pid_a}/oast/interactions"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    let ia: Vec<serde_json::Value> = serde_json::from_str(&ia_b).unwrap();
    assert_eq!(ia.len(), 3, "ia={ia:?}");
    assert_eq!(ia[0]["correlation_status"], "correlated");
    assert_eq!(ia[0]["is_duplicate"], false);
    assert_eq!(ia[1]["correlation_status"], "correlated");
    assert_eq!(ia[1]["is_duplicate"], true);
    assert_eq!(ia[2]["correlation_status"], "expired_token");
    assert_eq!(ia[2]["expired"], true);

    let (_, ib_b) = http_call(
        node1.api_addr,
        "GET",
        &format!("/api/projects/{pid_b}/oast/interactions"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(serde_json::from_str::<Vec<serde_json::Value>>(&ib_b).unwrap().len(), 0);

    // Shutdown node1 and simulate a full process restart on the SAME SQLite file!
    node1.shutdown();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let node2 = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: Some(db_path.clone()),
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "project-a".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();

    let (st2_c, st2_b) = http_call(
        node2.api_addr,
        "POST",
        "/api/oast/start",
        Some(token),
        Some("fabian"),
        None,
        Some(r#"{"listen_addr":"127.0.0.1:0"}"#),
    )
    .await;
    assert_eq!(st2_c, 200);
    let oast_addr2: std::net::SocketAddr = serde_json::from_str::<serde_json::Value>(&st2_b).unwrap()
        ["listen_addr"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // Delayed callback arriving AFTER node restart STILL correlates against `tok1`!
    send_cb(oast_addr2, format!("/{tok1}?step=post_restart")).await;
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    let (_, ia2_b) = http_call(
        node2.api_addr,
        "GET",
        &format!("/api/projects/{pid_a}/oast/interactions?token={tok1}"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    let ia2: Vec<serde_json::Value> = serde_json::from_str(&ia2_b).unwrap();
    assert_eq!(ia2.len(), 3, "expected 2 pre-restart + 1 post-restart interaction: {ia2:?}");
    assert!(ia2[2]["path"].as_str().unwrap().contains("post_restart"));

    node2.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn par24_declarative_workflows_cycle_guard_secret_redaction_and_rewrite_presets() {
    let token = "par24-tok";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "par24-app".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();
    let (_, st_b) = http_call(node.api_addr, "GET", "/api/status", Some(token), None, None, None).await;
    let pid = serde_json::from_str::<serde_json::Value>(&st_b).unwrap()["active_project_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Testable response-rewrite presets list & before/after preview
    let (pc, pb) = http_call(node.api_addr, "GET", "/api/rewrite-presets", Some(token), None, None, None).await;
    assert_eq!(pc, 200);
    assert!(pb.contains("unhide_form_fields") && pb.contains("enable_disabled_fields"));

    let (pvc, pvb) = http_call(
        node.api_addr,
        "POST",
        "/api/rewrite-presets/preview",
        Some(token),
        None,
        None,
        Some(&serde_json::json!({
            "preset_id": "unhide_form_fields",
            "project_id": pid,
            "sample_html": "<input type=\"hidden\" name=\"admin\" value=\"0\">"
        }).to_string()),
    )
    .await;
    assert_eq!(pvc, 200, "pvb={pvb}");
    assert!(pvb.contains("data-spdr-unhidden"));

    // 2. Cyclic workflow is rejected at save time (HTTP 400)
    let (cyc_c, cyc_b) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/workflows"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "schema_version": "1",
            "id": "",
            "name": "Cyclic Bad",
            "kind": "conversion",
            "entry_node_id": "n1",
            "nodes": [
                { "id": "n1", "op": { "type": "set_var", "name": "a", "value": "1" }, "next": "n2" },
                { "id": "n2", "op": { "type": "set_var", "name": "b", "value": "2" }, "next": "n1" }
            ]
        }).to_string()),
    )
    .await;
    assert_eq!(cyc_c, 400, "cyclic workflow must be rejected: {cyc_b}");

    // 3. Valid passive workflow emits deduplicated finding with secret redacted from trace & evidence
    let (wc, wb) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/workflows"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "schema_version": "1",
            "id": "",
            "name": "Detect Debug Banner",
            "kind": "passive",
            "entry_node_id": "check",
            "nodes": [
                {
                    "id": "check",
                    "op": {
                        "type": "branch_regex",
                        "pattern": "X-Internal-Debug:\\s*1",
                        "on_match_node": "emit",
                        "on_miss_node": null
                    }
                },
                {
                    "id": "emit",
                    "op": {
                        "type": "emit_finding",
                        "rule_id": "wf.internal_debug",
                        "title": "Internal debug header exposed",
                        "severity": "medium",
                        "category": "misconfiguration",
                        "confidence": "medium",
                        "description": "Detected X-Internal-Debug",
                        "remediation": "Strip debug headers"
                    }
                }
            ]
        }).to_string()),
    )
    .await;
    assert_eq!(wc, 200, "wb={wb}");
    let wid = serde_json::from_str::<serde_json::Value>(&wb).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (rc, rb) = http_call(
        node.api_addr,
        "POST",
        &format!("/api/projects/{pid}/workflows/{wid}/run"),
        Some(token),
        Some("fabian"),
        None,
        Some(&serde_json::json!({
            "input_text": "HTTP/1.1 200 OK\r\nX-Internal-Debug: 1\r\nAuthorization: Bearer WF-SECRET-TOKEN\r\n\r\nok",
            "dry_run": false,
            "persist_findings": true
        }).to_string()),
    )
    .await;
    assert_eq!(rc, 200, "rb={rb}");
    assert!(!rb.contains("WF-SECRET-TOKEN"), "workflow trace/evidence leaked secret!");
    let rv: serde_json::Value = serde_json::from_str(&rb).unwrap();
    assert_eq!(rv["ok"], true);
    assert_eq!(rv["emitted_findings"].as_array().unwrap().len(), 1);

    let (_, fb) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/findings"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert!(fb.contains("wf.internal_debug"));

    node.shutdown();
}

#[tokio::test]
async fn update_restart_endpoint_enforces_admin_role_invokes_hook_and_audits() {
    let token = "restart-admin-tok";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "restart-test".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();

    // 1. Without a configured restart hook, admin receives 501 restart_unavailable
    let (c501, b501) = http_call(
        node.api_addr,
        "POST",
        "/api/update/restart",
        Some(token),
        Some("dean"),
        None,
        Some("{}"),
    )
    .await;
    assert_eq!(c501, 501, "expected 501 without hook, got {c501}: {b501}");
    assert!(b501.contains("restart_unavailable"));

    // 2. Scoped non-admin token is rejected with 403 insufficient_role
    let (tc, tb) = http_call(
        node.api_addr,
        "POST",
        "/api/tokens",
        Some(token),
        Some("dean"),
        None,
        Some(r#"{"principal":"agent","name":"ro","role":"read_only","project_ids":[]}"#),
    )
    .await;
    assert_eq!(tc, 200, "tb={tb}");
    let ro_secret = serde_json::from_str::<serde_json::Value>(&tb).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let (c403, b403) = http_call(
        node.api_addr,
        "POST",
        "/api/update/restart",
        Some(&ro_secret),
        Some("agent"),
        None,
        Some("{}"),
    )
    .await;
    assert_eq!(c403, 403, "expected 403 for read_only token: {b403}");
    assert!(b403.contains("insufficient_role"));

    // 3. Register restart hook -> admin POST /api/update/restart invokes hook & records audit
    let invoked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let invoked_c = std::sync::Arc::clone(&invoked);
    node.runtime.set_restart_hook(move || {
        invoked_c.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    });

    let (c200, b200) = http_call(
        node.api_addr,
        "POST",
        "/api/update/restart",
        Some(token),
        Some("dean"),
        None,
        Some("{}"),
    )
    .await;
    assert_eq!(c200, 200, "b200={b200}");
    assert!(invoked.load(std::sync::atomic::Ordering::SeqCst));
    let v: serde_json::Value = serde_json::from_str(&b200).unwrap();
    assert_eq!(v["restarting"], true);

    let pid = node.runtime.proxy_ctx.current_project_id();
    let (ac, ab) = http_call(
        node.api_addr,
        "GET",
        &format!("/api/projects/{pid}/actions"),
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(ac, 200);
    assert!(ab.contains("update_restart"), "expected update_restart audit: {ab}");

    node.shutdown();
}

#[tokio::test]
async fn sql_union_confirmation_api_reports_a_template_and_an_agent_finding() {
    use spidertron_proxy::wire::read_raw_http_request;
    use tokio::net::TcpListener;

    let token = "sql-union-test";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "sql-union".into(),
        no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let request = String::from_utf8_lossy(&raw);
                let path = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/").to_string();
                let encoded = path.split_once("q=").map(|(_, rest)| rest).unwrap_or("");
                let mut input = Vec::new();
                let bytes = encoded.as_bytes();
                let mut i = 0;
                while i < bytes.len() {
                    match (bytes[i], bytes.get(i + 1..i + 3).and_then(|hex| u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok())) {
                        (b'%', Some(byte)) => { input.push(byte); i += 3; }
                        (byte, _) => { input.push(byte); i += 1; }
                    }
                }
                let input = String::from_utf8_lossy(&input).into_owned();
                let result: Result<String, String> = (|| {
                    let conn = rusqlite::Connection::open_in_memory().map_err(|e| e.to_string())?;
                    conn.execute_batch("CREATE TABLE items(id INTEGER, name TEXT); INSERT INTO items VALUES (1, 'alpha');").map_err(|e| e.to_string())?;
                    let mut statement = conn.prepare(&format!("SELECT id, name FROM items WHERE (name LIKE '%{input}%')")).map_err(|e| e.to_string())?;
                    let mut rows = statement.query([]).map_err(|e| e.to_string())?;
                    let mut names = Vec::new();
                    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
                        names.push(format!("{:?}", row.get::<_, rusqlite::types::Value>(1).map_err(|e| e.to_string())?));
                    }
                    Ok(serde_json::json!({ "data": names }).to_string())
                })();
                let (status, body) = match result {
                    Ok(body) => ("200 OK", body),
                    Err(error) => ("500 Internal Server Error", serde_json::json!({ "error": format!("SQLITE_ERROR: {error}") }).to_string()),
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/scope"), Some(token), None, None,
        Some(r#"{"rule_type":"include","host_pattern":"127.0.0.1","enabled":true}"#)).await;
    assert_eq!(code, 200, "{body}");
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"),
        Some(token), None, None, Some(&serde_json::json!({
            "target_host": "127.0.0.1", "target_port": port, "use_tls": false,
            "raw_request_text": format!("GET /search?q=alpha HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
        }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let exchange_id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["exchange"]["id"].as_str().unwrap().to_string();

    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/scan/sql-union"),
        Some(token), None, None, Some(&serde_json::json!({ "exchange_id": exchange_id }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let report: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(report["status"], "confirmed", "{report}");
    assert_eq!((report["parameter"].as_str(), report["context_prefix"].as_str(), report["column_count"].as_u64()),
        (Some("q"), Some("')"), Some(2)), "{report}");
    assert_eq!(report["reflected_columns"], serde_json::json!([2]), "{report}");
    let template = report["value_template"].as_str().unwrap();
    assert!(template.ends_with("') UNION SELECT NULL,{2}-- -"), "{template}");
    assert!(report["schema"].is_null() && report["schema_note"].is_null(), "{report}");
    // Opt-in schema read through the same UNION, here from a JSON response.
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/scan/sql-union"),
        Some(token), None, None, Some(&serde_json::json!({ "exchange_id": exchange_id, "read_schema": true }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    let with_schema: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(with_schema["schema"]["source"], "sqlite_master", "{with_schema}");
    assert_eq!(with_schema["schema"]["tables"], serde_json::json!([{"name": "items", "columns": ["id", "name"]}]), "{with_schema}");
    assert_eq!(with_schema["probes_sent"].as_u64(), report["probes_sent"].as_u64().map(|sent| sent + 1));

    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/findings/agent?actionability=exploit_lead"), Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let page: serde_json::Value = serde_json::from_str(&body).unwrap();
    let lead = page["findings"].as_array().unwrap().iter().find(|finding| finding["type"] == "sql_union_extraction").expect("agent finding");
    assert_eq!(lead["target"], serde_json::json!({"method": "GET", "path": "/search", "parameter": "q"}), "{page}");
    assert!(lead["evidence"].as_str().unwrap().contains(template), "{lead}");
    assert_eq!(lead["status"], "tested", "{lead}");

    let (code, _) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/scan/sql-union"),
        Some(token), None, None, Some(r#"{"exchange_id":"missing"}"#)).await;
    assert_eq!(code, 404);
    let (code, _) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/scan/sql-union"),
        None, None, None, Some(&serde_json::json!({ "exchange_id": exchange_id }).to_string())).await;
    assert_eq!(code, 401);
    target.abort();
    node.shutdown();
}

#[tokio::test]
async fn agent_pairing_needs_an_operator_decision_and_hands_the_token_to_the_requester_once() {
    let token = "pairing-root";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(token.into()),
        upstream_proxy: None, default_project_name: "pairing".into(), no_auto_update: true, discovery: None,
    }).await.unwrap();
    let pid = node.runtime.proxy_ctx.current_project_id();
    let json = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap_or_else(|_| panic!("{text}"));
    let ask = |name: &'static str, role: Option<&'static str>| async move {
        let body = match role {
            Some(role) => serde_json::json!({ "name": name, "role": role }),
            None => serde_json::json!({ "name": name }),
        }.to_string();
        http_call(node.api_addr, "POST", "/api/pair/request", None, None, None, Some(&body)).await
    };
    let poll = |id: String, secret: String| async move {
        let (code, _, body) = http_call_with_headers(node.api_addr, "GET", &format!("/api/pair/request/{id}"),
            &[("X-Spidertron-Pairing-Secret", secret.as_str())], None).await;
        (code, body)
    };

    // Without a credential an agent can ask, and nothing else.
    let (code, _) = http_call(node.api_addr, "GET", "/api/pairing", None, None, None, None).await;
    assert_eq!(code, 401);
    let (code, body) = ask("recon-bot", None).await;
    assert_eq!(code, 200, "{body}");
    let asked = json(&body);
    let (id, secret) = (asked["request_id"].as_str().unwrap().to_string(), asked["secret"].as_str().unwrap().to_string());
    let pairing_code = asked["pairing_code"].as_str().unwrap().to_string();
    assert_eq!((asked["status"].as_str(), asked["requested_role"].as_str()), (Some("pending"), Some("request_gen")), "{asked}");
    assert_eq!(pairing_code.chars().filter(|c| *c != '-').count(), 26, "{pairing_code}");
    assert!(asked["token"].is_null());
    for (name, role) in [("", None), ("<script>", None), ("ok", Some("admin")), ("ok", Some("root"))] {
        let (code, body) = ask(name, role).await;
        assert_eq!(code, 400, "{name:?} {role:?} {body}");
    }

    // The operator sees the name and the same code, never the secret.
    let (code, body) = http_call(node.api_addr, "GET", "/api/pairing", Some(token), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    assert!(!body.contains(&secret), "{body}");
    let overview = json(&body);
    assert_eq!(overview["policy"]["mode"], "ask");
    let listed = &overview["requests"][0];
    assert_eq!((listed["agent_name"].as_str(), listed["pairing_code"].as_str(), listed["remote_addr"].as_str()),
        (Some("recon-bot"), Some(pairing_code.as_str()), Some("127.0.0.1")), "{overview}");

    // Polling needs the secret; a pending request yields no token.
    let (code, _) = poll(id.clone(), "spdp_wrong".into()).await;
    assert_eq!(code, 404);
    let (code, _) = http_call(node.api_addr, "GET", &format!("/api/pair/request/{id}"), Some(token), None, None, None).await;
    assert_eq!(code, 404);
    let (code, body) = poll(id.clone(), secret.clone()).await;
    assert_eq!((code, json(&body)["status"].as_str().map(str::to_string), json(&body)["token"].is_null()), (200, Some("pending".into()), true));

    // Approval cannot grant admin; a valid approval mints one project-scoped token.
    let approve_path = format!("/api/pairing/requests/{id}/approve");
    let (code, _) = http_call(node.api_addr, "POST", &approve_path, None, None, None, Some("{}")).await;
    assert_eq!(code, 401);
    let (code, body) = http_call(node.api_addr, "POST", &approve_path, Some(token), None, None, Some(r#"{"role":"admin"}"#)).await;
    assert_eq!(code, 400, "{body}");
    let (code, body) = http_call(node.api_addr, "POST", &approve_path, Some(token), None, None, Some(r#"{"expires_in_secs":3600}"#)).await;
    assert_eq!(code, 200, "{body}");
    let approved = json(&body);
    assert_eq!((approved["status"].as_str(), approved["decided_by"].as_str(), approved["granted_role"].as_str()),
        (Some("approved"), Some("operator"), Some("request_gen")), "{approved}");
    assert!(!body.contains("spdr_"), "{body}");
    let (code, _) = http_call(node.api_addr, "POST", &approve_path, Some(token), None, None, Some("{}")).await;
    assert_eq!(code, 409);
    let (code, _) = http_call(node.api_addr, "POST", &format!("/api/pairing/requests/{id}/reject"), Some(token), None, None, None).await;
    assert_eq!(code, 409);

    // The requester collects the token exactly once.
    let (code, body) = poll(id.clone(), secret.clone()).await;
    assert_eq!(code, 200, "{body}");
    let agent_token = json(&body)["token"].as_str().expect("token").to_string();
    assert!(agent_token.starts_with("spdr_"));
    let (_, body) = poll(id.clone(), secret.clone()).await;
    assert!(json(&body)["token"].is_null() && json(&body)["collected"] == true, "{body}");

    // The token works for its project and role and cannot manage pairing or tokens.
    let (code, _) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges?limit=1"), Some(&agent_token), None, None, None).await;
    assert_eq!(code, 200);
    for (method, path) in [("GET", "/api/pairing"), ("GET", "/api/tokens"), ("POST", approve_path.as_str())] {
        let (code, _) = http_call(node.api_addr, method, path, Some(&agent_token), None, None, Some("{}")).await;
        assert_eq!(code, 403, "{method} {path}");
    }
    let (_, body) = http_call(node.api_addr, "GET", "/api/tokens", Some(token), None, None, None).await;
    let credential = json(&body).as_array().unwrap().iter().find(|t| t["principal"] == "recon-bot").cloned().expect("credential");
    assert_eq!((credential["role"].as_str(), credential["project_ids"].clone(), credential["name"].as_str()),
        (Some("request_gen"), serde_json::json!([pid]), Some("paired:recon-bot")), "{credential}");
    let lifetime = credential["expires_at_ms"].as_i64().unwrap() - credential["created_at_ms"].as_i64().unwrap();
    assert!((3_599_000..=3_601_000).contains(&lifetime), "{lifetime}");

    // Pairing events reach the operator's event feed and not the paired agent's.
    let (_, body) = http_call(node.api_addr, "GET", "/api/events?since=0&limit=500", Some(token), None, None, None).await;
    assert!(body.contains("\"pairing_updated\"") && !body.contains(&secret) && !body.contains(&agent_token), "{body}");
    let (code, body) = http_call(node.api_addr, "GET", "/api/events?since=0&limit=500", Some(&agent_token), None, None, None).await;
    assert_eq!(code, 200);
    assert!(!body.contains("\"pairing_updated\""), "{body}");

    // A rejected request never yields a token; a read-only request is granted read-only.
    let (_, body) = ask("noisy", None).await;
    let noisy = json(&body);
    let (code, _) = http_call(node.api_addr, "POST", &format!("/api/pairing/requests/{}/reject", noisy["request_id"].as_str().unwrap()), Some(token), None, None, None).await;
    assert_eq!(code, 200);
    let (_, body) = poll(noisy["request_id"].as_str().unwrap().into(), noisy["secret"].as_str().unwrap().into()).await;
    assert_eq!((json(&body)["status"].as_str().map(str::to_string), json(&body)["token"].is_null()), (Some("rejected".into()), true));

    // Policy: invalid values are refused, auto-reject and auto-approve decide at request time.
    let (code, _) = http_call(node.api_addr, "PUT", "/api/pairing/policy", Some(token), None, None, Some(r#"{"mode":"auto_approve","role":"admin"}"#)).await;
    assert_eq!(code, 400);
    let (code, _) = http_call(node.api_addr, "PUT", "/api/pairing/policy", Some(&agent_token), None, None, Some(r#"{"mode":"auto_approve"}"#)).await;
    assert_eq!(code, 403);
    let (code, body) = http_call(node.api_addr, "PUT", "/api/pairing/policy", Some(token), None, None, Some(r#"{"mode":"auto_reject"}"#)).await;
    assert_eq!(code, 200, "{body}");
    let (_, body) = ask("late", None).await;
    assert_eq!((json(&body)["status"].as_str().map(str::to_string), json(&body)["token"].is_null()), (Some("rejected".into()), true), "{body}");
    let (code, body) = http_call(node.api_addr, "PUT", "/api/pairing/policy", Some(token), None, None,
        Some(r#"{"mode":"auto_approve","role":"read_only","token_lifetime_secs":600}"#)).await;
    assert_eq!(code, 200, "{body}");
    let (_, body) = ask("auto", None).await;
    let auto = json(&body);
    assert_eq!((auto["status"].as_str(), auto["granted_role"].as_str()), (Some("approved"), Some("read_only")), "{auto}");
    assert!(auto["token"].is_null(), "the token is collected with the secret, not returned by the request");
    let (_, body) = poll(auto["request_id"].as_str().unwrap().into(), auto["secret"].as_str().unwrap().into()).await;
    let read_token = json(&body)["token"].as_str().expect("token").to_string();
    let (code, _) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges?limit=1"), Some(&read_token), None, None, None).await;
    assert_eq!(code, 200);
    let (code, _) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"), Some(&read_token), None, None, Some("{}")).await;
    assert_eq!(code, 403);
    let (_, body) = http_call(node.api_addr, "GET", "/api/pairing", Some(token), None, None, None).await;
    let overview = json(&body);
    assert_eq!(overview["policy"], serde_json::json!({"mode": "auto_approve", "role": "read_only", "token_lifetime_secs": 600, "auto_approve_project_ids": []}));
    let by_policy = overview["requests"].as_array().unwrap().iter().find(|r| r["agent_name"] == "auto").unwrap();
    assert_eq!((by_policy["decided_by"].as_str(), by_policy["collected"].as_bool()), (Some("policy"), Some(true)), "{by_policy}");

    // Pending requests are capped.
    let (code, _) = http_call(node.api_addr, "PUT", "/api/pairing/policy", Some(token), None, None, Some(r#"{"mode":"ask"}"#)).await;
    assert_eq!(code, 200);
    for n in 0..16 {
        let (code, body) = ask("flood", None).await;
        assert_eq!(code, 200, "{n} {body}");
    }
    let (code, body) = ask("flood", None).await;
    assert_eq!(code, 429, "{body}");

    // The audit ledger records request and decision.
    let (_, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/actions?limit=200"), Some(token), None, None, None).await;
    for kind in ["pairing.request", "pairing.approve", "pairing.reject", "pairing.policy"] {
        assert!(body.contains(kind), "{kind} missing from {body}");
    }
    assert!(!body.contains(&secret) && !body.contains(&agent_token));
    node.shutdown();
}

#[tokio::test]
async fn paired_agents_get_projects_keep_their_identity_and_stay_in_scope_where_confined() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Two loopback targets: one will be in scope, one never is.
    let hits = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
    let mut ports = Vec::new();
    for counter in &hits {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ports.push(listener.local_addr().unwrap().port());
        let counter = Arc::clone(counter);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else { break; };
                let counter = Arc::clone(&counter);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    if socket.read(&mut buf).await.unwrap_or(0) == 0 { return; }
                    counter.fetch_add(1, Ordering::SeqCst);
                    let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                });
            }
        });
    }
    let (in_port, out_port) = (ports[0], ports[1]);

    let root = "agents-root";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(root.into()),
        upstream_proxy: None, default_project_name: "alpha".into(), no_auto_update: true, discovery: None,
    }).await.unwrap();
    let addr = node.api_addr;
    let alpha = node.runtime.proxy_ctx.current_project_id();
    let json = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap_or_else(|_| panic!("{text}"));
    let mut others = Vec::new();
    for name in ["beta", "gamma"] {
        let (code, body) = http_call(addr, "POST", "/api/projects", Some(root), None, None,
            Some(&serde_json::json!({ "name": name }).to_string())).await;
        assert_eq!(code, 200, "{body}");
        others.push(json(&body)["id"].as_str().unwrap().to_string());
    }
    let (beta, gamma) = (others[0].clone(), others[1].clone());
    assert_eq!(node.runtime.proxy_ctx.current_project_id(), alpha);

    let ask = |body: serde_json::Value, bearer: Option<String>| async move {
        let header = bearer.map(|t| format!("Bearer {t}"));
        let headers: Vec<(&str, &str)> = header.as_deref().map(|h| vec![("Authorization", h)]).unwrap_or_default();
        let (code, _, text) = http_call_with_headers(addr, "POST", "/api/pair/request", &headers, Some(&body.to_string())).await;
        (code, text)
    };
    let collect = |asked: serde_json::Value| async move {
        let (_, _, body) = http_call_with_headers(addr, "GET", &format!("/api/pair/request/{}", asked["request_id"].as_str().unwrap()),
            &[("X-Spidertron-Pairing-Secret", asked["secret"].as_str().unwrap())], None).await;
        serde_json::from_str::<serde_json::Value>(&body).unwrap()
    };

    // A project that does not exist is refused; a named project is resolved by name.
    let (code, body) = ask(serde_json::json!({ "name": "a1", "projects": ["nope"] }), None).await;
    assert_eq!((code, json(&body)["code"].as_str().map(str::to_string)), (404, Some("unknown_project".into())), "{body}");
    let (code, body) = ask(serde_json::json!({ "name": "a1", "projects": ["BETA"] }), None).await;
    assert_eq!(code, 200, "{body}");
    let asked = json(&body);
    assert_eq!((asked["status"].as_str(), asked["project_ids"].clone()), (Some("pending"), serde_json::json!([beta])), "{asked}");
    let (code, body) = http_call(addr, "POST", &format!("/api/pairing/requests/{}/approve", asked["request_id"].as_str().unwrap()),
        Some(root), None, None, Some("{}")).await;
    assert_eq!(code, 200, "{body}");
    let a1 = collect(asked).await;
    let a1_token = a1["token"].as_str().unwrap_or_else(|| panic!("{a1}")).to_string();

    // By default the credential does not expire and covers only the requested project.
    let (_, body) = http_call(addr, "GET", "/api/tokens", Some(root), None, None, None).await;
    let tokens = json(&body);
    let credential = tokens.as_array().unwrap().iter().find(|t| t["principal"] == "a1").unwrap().clone();
    assert!(credential["expires_at_ms"].is_null(), "{credential}");
    assert_eq!(credential["project_ids"], serde_json::json!([beta]));
    let a1_id = credential["id"].as_str().unwrap().to_string();
    let (code, _) = http_call(addr, "GET", &format!("/api/projects/{beta}/tasks"), Some(&a1_token), None, None, None).await;
    assert_eq!(code, 200);
    let (code, _) = http_call(addr, "GET", &format!("/api/projects/{alpha}/tasks"), Some(&a1_token), None, None, None).await;
    assert_eq!(code, 403);

    // Projects on the automatic list are granted without asking; a mixed request still waits.
    let policy = serde_json::json!({ "mode": "ask", "role": "request_gen", "auto_approve_project_ids": [gamma] });
    let (code, body) = http_call(addr, "PUT", "/api/pairing/policy", Some(root), None, None, Some(&policy.to_string())).await;
    assert_eq!(code, 200, "{body}");
    assert!(json(&body)["token_lifetime_secs"].is_null(), "{body}");
    let (_, body) = ask(serde_json::json!({ "name": "a2", "projects": ["gamma"] }), None).await;
    let asked = json(&body);
    assert_eq!(asked["status"], "approved", "{asked}");
    let a2 = collect(asked).await;
    let a2_token = a2["token"].as_str().unwrap().to_string();
    let (_, body) = ask(serde_json::json!({ "name": "a3", "projects": ["gamma", "alpha"] }), None).await;
    assert_eq!(json(&body)["status"], "pending", "{body}");

    // A paired agent asks for another project with its own credential: same token, more projects.
    let (code, body) = ask(serde_json::json!({ "projects": ["beta"] }), Some(a1_token.clone())).await;
    assert_eq!(code, 400, "already has beta: {body}");
    let (code, body) = ask(serde_json::json!({ "projects": ["alpha"] }), Some(root.to_string())).await;
    assert_eq!((code, json(&body)["code"].as_str().map(str::to_string)), (400, Some("not_a_paired_agent".into())), "{body}");
    let (code, body) = ask(serde_json::json!({ "name": "someone-else", "projects": ["gamma"] }), Some(a1_token.clone())).await;
    assert_eq!(code, 200, "{body}");
    let more = json(&body);
    assert_eq!((more["status"].as_str(), more["agent_name"].as_str(), more["adds_to_existing_credential"].as_bool()),
        (Some("approved"), Some("a1"), Some(true)), "the name comes from the credential: {more}");
    assert!(collect(more).await["token"].is_null());
    let (code, _) = http_call(addr, "GET", &format!("/api/projects/{gamma}/tasks"), Some(&a1_token), None, None, None).await;
    assert_eq!(code, 200, "the existing token now reaches gamma");

    // An agent cannot pass as someone else or as a person, and cannot move the active project.
    let (code, body) = http_call_with_headers(addr, "POST", &format!("/api/projects/{beta}/tasks"),
        &[("Authorization", &format!("Bearer {a1_token}")), ("X-Spidertron-Actor", "operator"), ("X-Spidertron-Actor-Kind", "human")],
        Some(r#"{"title":"map the login flow"}"#)).await.pipe(|(c, _, b)| (c, b));
    assert_eq!(code, 200, "{body}");
    assert_eq!(json(&body)["created_by"], "a1", "{body}");
    let (code, body) = http_call(addr, "POST", "/api/projects/active", Some(&a1_token), None, None,
        Some(&serde_json::json!({ "project_id": beta }).to_string())).await;
    assert_eq!(code, 403, "{body}");
    assert_eq!(node.runtime.proxy_ctx.current_project_id(), alpha);

    // Confinement: beta gets one Include rule and agents are held to it.
    let oneshot = |pid: String, token: String, port: u16, extra: serde_json::Value| async move {
        let mut body = serde_json::json!({ "target_host": "127.0.0.1", "target_port": port,
            "raw_request_text": format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n") });
        for (k, v) in extra.as_object().unwrap() { body[k] = v.clone(); }
        http_call(addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"), Some(&token), None, None, Some(&body.to_string())).await
    };
    let none = serde_json::json!({});
    let (code, _) = oneshot(beta.clone(), a1_token.clone(), out_port, none.clone()).await;
    assert_eq!((code, hits[1].load(Ordering::SeqCst)), (200, 1), "unconfined agents reach any target");
    let rule = serde_json::json!({ "rule_type": "include", "host_pattern": "127.0.0.1", "port": in_port });
    let (code, body) = http_call(addr, "POST", &format!("/api/projects/{beta}/scope"), Some(root), None, None, Some(&rule.to_string())).await;
    assert_eq!(code, 200, "{body}");
    let (code, _) = http_call(addr, "PUT", "/api/agents/scope", Some(&a1_token), None, None,
        Some(&serde_json::json!({ "project_id": beta, "enforced": false }).to_string())).await;
    assert_eq!(code, 403, "an agent cannot change confinement");
    let (code, body) = http_call(addr, "PUT", "/api/agents/scope", Some(root), None, None,
        Some(&serde_json::json!({ "project_id": "beta", "enforced": true }).to_string())).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(json(&body)["scope_enforced_project_ids"], serde_json::json!([beta]));

    let (code, body) = oneshot(beta.clone(), a1_token.clone(), in_port, none.clone()).await;
    assert_eq!((code, hits[0].load(Ordering::SeqCst)), (200, 1), "{body}");
    let (code, body) = oneshot(beta.clone(), a1_token.clone(), out_port, none.clone()).await;
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("agent_scope") || body.contains("agent scope enforcement"), "{body}");
    assert_eq!(hits[1].load(Ordering::SeqCst), 1, "nothing was sent outside the scope");
    // Naming the in-scope host while connecting elsewhere is refused too.
    let (_, body) = oneshot(beta.clone(), a1_token.clone(), in_port, serde_json::json!({ "connect_ip": format!("127.0.0.1:{out_port}") })).await;
    assert!(body.contains("connect address"), "{body}");
    assert_eq!((hits[0].load(Ordering::SeqCst), hits[1].load(Ordering::SeqCst)), (1, 1));
    // The agent can neither widen the scope nor reroute, and a scan cannot add scope for it.
    let widen = serde_json::json!({ "rule_type": "include", "host_pattern": "127.0.0.1", "port": out_port });
    let (code, body) = http_call(addr, "POST", &format!("/api/projects/{beta}/scope"), Some(&a1_token), None, None, Some(&widen.to_string())).await;
    assert_eq!(code, 403, "{body}");
    let (code, _) = http_call(addr, "PUT", &format!("/api/projects/{beta}/routing"), Some(&a1_token), None, None, Some("{}")).await;
    assert_eq!(code, 403);
    let (code, body) = http_call(addr, "POST", &format!("/api/projects/{beta}/quickscan"), Some(&a1_token), None, None,
        Some(&serde_json::json!({ "target": format!("http://127.0.0.1:{out_port}/"), "max_pages": 1 }).to_string())).await;
    assert!(code >= 400 && body.contains("agent scope enforcement"), "{code} {body}");
    assert_eq!(hits[1].load(Ordering::SeqCst), 1);
    // The operator is not confined, and neither is an agent in a project without confinement.
    let (_, _) = oneshot(beta.clone(), root.to_string(), out_port, none.clone()).await;
    assert_eq!(hits[1].load(Ordering::SeqCst), 2);
    let (_, _) = oneshot(gamma.clone(), a2_token.clone(), out_port, none.clone()).await;
    assert_eq!(hits[1].load(Ordering::SeqCst), 3, "two agents work in different projects at once");

    // The operator sees each agent, where it last worked and what it did.
    let (code, _) = http_call(addr, "GET", "/api/agents", Some(&a1_token), None, None, None).await;
    assert_eq!(code, 403);
    let (code, body) = http_call(addr, "GET", "/api/agents", Some(root), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let overview = json(&body);
    let agent = |name: &str| overview["agents"].as_array().unwrap().iter().find(|a| a["name"] == name).unwrap().clone();
    assert_eq!((agent("a1")["state"].as_str(), agent("a1")["last_project_id"].as_str()), (Some("active"), Some(beta.as_str())), "{overview}");
    assert_eq!(agent("a2")["last_project_id"].as_str(), Some(gamma.as_str()));
    assert_eq!(agent("a1")["project_ids"], serde_json::json!([beta, gamma]));
    assert!(!body.contains(&a1_token));
    let (code, body) = http_call(addr, "GET", "/api/agents/a1/activity", Some(root), None, None, None).await;
    assert_eq!(code, 200, "{body}");
    let activity = json(&body);
    let in_beta = activity["projects"].as_array().unwrap().iter().find(|p| p["project_id"] == beta.as_str()).unwrap().clone();
    assert_eq!((in_beta["scope_enforced"].as_bool(), in_beta["tasks"][0]["title"].as_str()), (Some(true), Some("map the login flow")), "{in_beta}");
    assert!(in_beta["actions"].as_array().unwrap().iter().any(|a| a["action_type"] == "replay.oneshot" && a["actor_kind"] == "agent"), "{in_beta}");
    assert_eq!(in_beta["recent_requests_refused_by_scope"], 2, "{in_beta}");
    assert_eq!(in_beta["recent_exchanges"].as_array().unwrap().len(), 4);
    assert!(activity["projects"].as_array().unwrap().iter().all(|p| p["project_id"] != alpha.as_str()), "{activity}");

    // Taking a project away narrows the token; taking the last one revokes it.
    let (code, body) = http_call(addr, "POST", &format!("/api/agents/{a1_id}/projects/{gamma}/remove"), Some(root), None, None, None).await;
    assert_eq!((code, json(&body)["project_ids"].clone(), json(&body)["revoked"].as_bool()), (200, serde_json::json!([beta]), Some(false)), "{body}");
    let (code, _) = http_call(addr, "GET", &format!("/api/projects/{gamma}/tasks"), Some(&a1_token), None, None, None).await;
    assert_eq!(code, 403);
    let (_, body) = http_call(addr, "POST", &format!("/api/agents/{a1_id}/projects/{beta}/remove"), Some(root), None, None, None).await;
    assert_eq!(json(&body)["revoked"], true, "{body}");
    let (code, _) = http_call(addr, "GET", &format!("/api/projects/{beta}/tasks"), Some(&a1_token), None, None, None).await;
    assert_eq!(code, 401);

    node.shutdown();
}

trait Pipe: Sized {
    fn pipe<T>(self, f: impl FnOnce(Self) -> T) -> T { f(self) }
}
impl<T> Pipe for T {}
