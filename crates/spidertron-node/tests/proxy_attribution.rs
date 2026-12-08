//! Attribution of proxied and replayed traffic: where a request came from (`source`) is kept
//! apart from who sent it (`actor_name`/`actor_kind`) and from how that was established
//! (`attribution_basis`).
//!
//! Every node here runs in-process on random loopback ports, and every target is a local
//! listener started by the test, so nothing reaches the operator's own node or the network.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::Value;
use spidertron_core::http::{decoded_body_view, find_header_end, parse_raw_response};
use spidertron_node::{NodeConfig, RunningNode};
use spidertron_proxy::wire::read_raw_http_response;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ROOT: &str = "attribution-root-token";

/// Runs a test body on a multi-thread runtime with 8 MiB worker stacks: the node's request
/// futures are large, and Windows gives the test thread only 1 MiB.
fn run<F: std::future::Future<Output = ()> + Send + 'static>(body: F) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(8 * 1024 * 1024)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move { tokio::spawn(body).await.unwrap() });
}

async fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    for (name, value) in extra_headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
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

async fn api_json(addr: SocketAddr, method: &str, path: &str, token: &str, headers: &[(&str, &str)], body: Option<Value>) -> Value {
    let body = body.map(|b| b.to_string());
    let (code, text) = http_call(addr, method, path, Some(token), headers, body.as_deref()).await;
    assert_eq!(code, 200, "{method} {path}: {text}");
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{method} {path} returned non-JSON ({e}): {text}"))
}

async fn start_node(db_path: Option<PathBuf>) -> RunningNode {
    RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path,
        database_url: None,
        auth_token: Some(ROOT.into()),
        upstream_proxy: None,
        default_project_name: "attribution".into(),
        no_auto_update: true,
        discovery: None,
    })
    .await
    .unwrap()
}

/// A local HTTP target that answers every request with `200 ok` and keeps each request head.
async fn spawn_target() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                log.lock().unwrap().push(String::from_utf8_lossy(&buf).to_string());
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                let _ = sock.flush().await;
            });
        }
    });
    (port, seen)
}

/// Sends one absolute-form GET through the node's proxy, optionally with a proxy-auth header.
async fn via_proxy(proxy: SocketAddr, target_port: u16, path: &str, proxy_auth: Option<&str>) -> u16 {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    let mut req = format!("GET http://127.0.0.1:{target_port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n");
    if let Some(user_pass) = proxy_auth {
        req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", STANDARD.encode(user_pass)));
    }
    req.push_str("User-Agent: attribution-test/1\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut leftover = Vec::new();
    let raw = read_raw_http_response(&mut s, &mut leftover, "GET").await.unwrap();
    parse_raw_response(&raw).unwrap().status_code
}

/// The recorded exchange for `path`, waiting for the proxy to store it.
async fn exchange_for(addr: SocketAddr, pid: &str, path: &str) -> Value {
    for _ in 0..200 {
        let rows = api_json(addr, "GET", &format!("/api/projects/{pid}/exchanges?limit=500"), ROOT, &[], None).await;
        if let Some(row) = rows.as_array().unwrap().iter().find(|r| r["path"] == path) {
            return row.clone();
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("no exchange recorded for {path}");
}

fn attribution(row: &Value) -> (String, String, String, String) {
    let s = |key: &str| row[key].as_str().unwrap_or_default().to_string();
    (s("source"), s("actor_name"), s("actor_kind"), s("attribution_basis"))
}

fn tuple(source: &str, actor: &str, kind: &str, basis: &str) -> (String, String, String, String) {
    (source.into(), actor.into(), kind.into(), basis.into())
}

async fn active_project(addr: SocketAddr) -> String {
    let status = api_json(addr, "GET", "/api/status", ROOT, &[], None).await;
    status["active_project_id"].as_str().unwrap().to_string()
}

async fn mint_agent(addr: SocketAddr, name: &str) -> (String, String) {
    let made = api_json(addr, "POST", "/api/agents", ROOT, &[], Some(serde_json::json!({ "name": name }))).await;
    let token = made["token"].as_str().unwrap().to_string();
    assert!(token.starts_with(spidertron_core::attribution::SCOPED_TOKEN_PREFIX), "{made}");
    (token, made["token_id"].as_str().unwrap().to_string())
}

#[test]
fn proxy_traffic_is_attributed_by_credential_never_by_default_or_claim() {
    run(async {
        let node = start_node(None).await;
        let api = node.api_addr;
        let pid = active_project(api).await;
        let (target, seen) = spawn_target().await;
        // The legacy default-actor setting, which the desktop used to fill with the operator's
        // name, must not put that name on traffic nobody authenticated.
        api_json(api, "POST", "/api/tasks/active", ROOT, &[], Some(serde_json::json!({ "task_id": null, "default_actor_name": "dean" }))).await;
        let (token, token_id) = mint_agent(api, "daybreak").await;

        // 1. No credential at all: unattributed, not the operator and not an agent.
        assert_eq!(via_proxy(node.proxy_addr, target, "/none", None).await, 200);
        let row = exchange_for(api, &pid, "/none").await;
        assert_eq!(attribution(&row), tuple("proxy", "unattributed", "external", "unauthenticated"), "{row}");

        // 2. `Basic actor:task` names an actor without any secret: kept, but labelled a claim.
        assert_eq!(via_proxy(node.proxy_addr, target, "/claim", Some("daybreak:task-1")).await, 200);
        let row = exchange_for(api, &pid, "/claim").await;
        assert_eq!(attribution(&row), tuple("proxy", "daybreak", "agent", "proxy_claim"), "{row}");

        // 3. The agent's own credential as the proxy password: its forced identity, whatever
        //    the user part says. The secret is not stored and does not reach the target.
        assert_eq!(via_proxy(node.proxy_addr, target, "/credential", Some(&format!("someone-else:{token}"))).await, 200);
        let row = exchange_for(api, &pid, "/credential").await;
        assert_eq!(attribution(&row), tuple("proxy", "daybreak", "agent", "proxy_credential"), "{row}");
        assert!(row["transforms"].as_array().unwrap().iter().any(|t| t == "proxy.redact_proxy_credential"), "{row}");
        let eid = row["id"].as_str().unwrap();
        let detail = api_json(api, "GET", &format!("/api/projects/{pid}/exchanges/{eid}"), ROOT, &[], None).await;
        let stored = detail.to_string();
        assert!(!stored.contains(&token), "the proxy credential was stored: {stored}");
        assert!(!stored.contains(&STANDARD.encode(format!("someone-else:{token}"))), "the proxy credential was stored");
        assert!(detail["req_original_text"].as_str().unwrap().contains("Proxy-Authorization: Basic [redacted spidertron credential]"), "{detail}");
        assert_eq!(detail["summary"]["attribution_basis"], "proxy_credential");
        {
            let heads = seen.lock().unwrap();
            let credential_head = heads.iter().find(|h| h.contains("/credential")).expect("target saw /credential");
            assert!(!credential_head.to_ascii_lowercase().contains("proxy-authorization"), "{credential_head}");
        }

        // 4. A credential-shaped password that does not verify: unattributed, flagged.
        assert_eq!(via_proxy(node.proxy_addr, target, "/bogus", Some("daybreak:spdr_0000000000000000")).await, 200);
        let row = exchange_for(api, &pid, "/bogus").await;
        assert_eq!(attribution(&row), tuple("proxy", "unattributed", "external", "rejected_credential"), "{row}");

        // 5. Revoking the credential removes its ability to name the agent on new requests.
        api_json(api, "POST", &format!("/api/tokens/{token_id}/revoke"), ROOT, &[], None).await;
        assert_eq!(via_proxy(node.proxy_addr, target, "/revoked", Some(&format!(":{token}"))).await, 200);
        let row = exchange_for(api, &pid, "/revoked").await;
        assert_eq!(attribution(&row), tuple("proxy", "unattributed", "external", "rejected_credential"), "{row}");

        // History filters and HTTPQL see the basis.
        let q = |expr: &str| format!("/api/projects/{pid}/exchanges?limit=500&httpql={}", urlencode(expr));
        let verified = api_json(api, "GET", &q(r#"actor_basis.eq:"proxy_credential""#), ROOT, &[], None).await;
        let paths: Vec<&str> = verified.as_array().unwrap().iter().map(|r| r["path"].as_str().unwrap()).collect();
        assert_eq!(paths, ["/credential"]);
        let unauth = api_json(api, "GET", &format!("/api/projects/{pid}/exchanges?limit=500&attribution_basis=unauthenticated"), ROOT, &[], None).await;
        let paths: Vec<&str> = unauth.as_array().unwrap().iter().map(|r| r["path"].as_str().unwrap()).collect();
        assert_eq!(paths, ["/none"]);
        let catalog = api_json(api, "GET", "/api/query/catalog", ROOT, &[], None).await;
        assert!(catalog.to_string().contains("actor_basis"), "{catalog}");

        // The agent activity view separates what the agent provably sent from what only
        // carries its name.
        let activity = api_json(api, "GET", "/api/agents/daybreak/activity", ROOT, &[], None).await;
        let project = activity["projects"].as_array().unwrap().iter().find(|p| p["project_id"] == pid.as_str()).expect("project in activity");
        let recent = project["recent_exchanges"].as_array().unwrap();
        let by_path = |path: &str| recent.iter().find(|e| e["path"] == path).unwrap_or_else(|| panic!("{path} missing: {activity}"));
        assert_eq!(by_path("/credential")["verified"], true);
        assert_eq!(by_path("/credential")["attribution_basis"], "proxy_credential");
        assert_eq!(by_path("/claim")["verified"], false);
        assert_eq!(by_path("/claim")["attribution_basis"], "proxy_claim");
        assert!(recent.iter().all(|e| e["path"] != "/none" && e["path"] != "/bogus"), "{activity}");
        assert_eq!(project["recent_requests_claimed_not_verified"], 1, "{activity}");

        // A report on a finding whose evidence came through the proxy unattributed says so,
        // whoever recorded the finding.
        let none_id = exchange_for(api, &pid, "/none").await["id"].as_str().unwrap().to_string();
        let finding = api_json(api, "POST", &format!("/api/projects/{pid}/findings"), ROOT, &[("X-Spidertron-Actor", "dean")],
            Some(serde_json::json!({ "title": "Attribution evidence", "exchange_id": none_id }))).await;
        let fid = finding["id"].as_str().unwrap().to_string();
        let report = api_json(api, "POST", &format!("/api/projects/{pid}/reports/export"), ROOT, &[],
            Some(serde_json::json!({ "format": "json", "finding_ids": [fid] }))).await;
        let content: Value = serde_json::from_str(report["content"].as_str().unwrap()).unwrap();
        let item = content["findings"].as_array().unwrap().iter().find(|f| f["id"] == fid.as_str()).unwrap();
        assert_eq!(item["actor_name"], "dean");
        assert_eq!(item["snapshot"]["sent_by_actor"], "unattributed");
        assert_eq!(item["snapshot"]["sent_by_basis"], "unauthenticated");

        node.shutdown();
    });
}

#[test]
fn api_replay_takes_the_paired_agent_identity_over_header_claims() {
    run(async {
        let node = start_node(None).await;
        let api = node.api_addr;
        let pid = active_project(api).await;
        let (target, _seen) = spawn_target().await;
        let (agent_token, _) = mint_agent(api, "daybreak").await;
        let replay = |path: &str| serde_json::json!({
            "target_host": "127.0.0.1",
            "target_port": target,
            "raw_request_text": format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\nConnection: close\r\n\r\n"),
        });
        let claim = [("X-Spidertron-Actor", "operator"), ("X-Spidertron-Actor-Kind", "human")];

        // One-shot replay records `source: cli` unless the body names another source; the
        // identity is what this test is about.
        // A paired agent claiming to be the operator is still the agent.
        api_json(api, "POST", &format!("/api/projects/{pid}/replay/oneshot"), &agent_token, &claim, Some(replay("/agent"))).await;
        let row = exchange_for(api, &pid, "/agent").await;
        assert_eq!(attribution(&row), tuple("cli", "daybreak", "agent", "agent_token"), "{row}");

        // An operator credential naming an actor: the name is that credential holder's claim.
        api_json(api, "POST", &format!("/api/projects/{pid}/replay/oneshot"), ROOT,
            &[("X-Spidertron-Actor", "fabian"), ("X-Spidertron-Actor-Kind", "agent")], Some(replay("/named"))).await;
        let row = exchange_for(api, &pid, "/named").await;
        assert_eq!(attribution(&row), tuple("cli", "fabian", "agent", "operator_claim"), "{row}");

        // No header: the default `operator`, still only a claim of the credential holder.
        api_json(api, "POST", &format!("/api/projects/{pid}/replay/oneshot"), ROOT, &[], Some(replay("/default"))).await;
        let row = exchange_for(api, &pid, "/default").await;
        assert_eq!(attribution(&row), tuple("cli", "operator", "human", "operator_claim"), "{row}");

        // The action ledger carries the same basis in its details.
        let actions = api_json(api, "GET", &format!("/api/projects/{pid}/actions?limit=200"), ROOT, &[], None).await;
        let agent_action = actions.as_array().unwrap().iter()
            .find(|a| a["actor_name"] == "daybreak" && a["action_type"].as_str().unwrap_or("").starts_with("replay"))
            .unwrap_or_else(|| panic!("no replay action by the agent: {actions}"));
        assert_eq!(agent_action["details"]["attribution_basis"], "agent_token", "{agent_action}");

        // The exported artifact envelope keeps it too.
        let eid = exchange_for(api, &pid, "/agent").await["id"].as_str().unwrap().to_string();
        let artifact = api_json(api, "GET", &format!("/api/projects/{pid}/exchanges/{eid}/artifact"), ROOT, &[], None).await;
        assert_eq!(artifact["attribution_basis"], "agent_token", "{artifact}");
        assert_eq!(artifact["actor_name"], "daybreak");

        node.shutdown();
    });
}

/// A project file as the release before the attribution basis wrote it is migrated in place
/// when a node opens it: old rows keep their actor and read back as `unknown`, new rows carry
/// their basis.
#[test]
fn a_database_from_before_the_attribution_basis_migrates_and_reads_unknown() {
    let dir = std::env::temp_dir().join(format!("spidertron-attribution-{}", spidertron_core::attribution::new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("legacy.db");
    let legacy_project = {
        // Today's schema minus the new column is exactly the previous release's layout: the
        // column was declared before the message columns, which stay last.
        let store = spidertron_store::SqliteStore::open(&db).unwrap();
        let project = spidertron_store::ProjectStore::create_project(&store, "legacy", "", "operator").unwrap();
        drop(store);
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute("ALTER TABLE exchanges DROP COLUMN attribution_basis", []).unwrap();
        let columns: Vec<String> = conn.prepare("SELECT name FROM pragma_table_info('exchanges')").unwrap()
            .query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
        assert!(!columns.iter().any(|c| c == "attribution_basis"));
        // A proxied row as the old proxy recorded it: actor `browser`, kind `browser`.
        conn.execute(
            "INSERT INTO exchanges (id, project_id, sequence_num, scheme, host, port, method, path, status_code,
                req_len, resp_len, source, actor_name, actor_kind, req_raw, resp_raw, created_at_ms)
             VALUES ('legacy-1', ?1, 1, 'http', '127.0.0.1', 9, 'GET', '/legacy', 200, 4, 2, 'proxy', 'browser', 'browser',
                X'47455420', X'6F6B', 1)",
            [&project.id],
        ).unwrap();
        project.id
    };

    run(async move {
        let node = start_node(Some(db.clone())).await;
        let api = node.api_addr;
        let row = exchange_for(api, &legacy_project, "/legacy").await;
        // History is not rewritten to look attributed or verified.
        assert_eq!(attribution(&row), tuple("proxy", "browser", "browser", "unknown"), "{row}");
        let detail = api_json(api, "GET", &format!("/api/projects/{legacy_project}/exchanges/legacy-1"), ROOT, &[], None).await;
        assert_eq!(detail["summary"]["attribution_basis"], "unknown");
        assert_eq!(STANDARD.decode(detail["req_raw_base64"].as_str().unwrap()).unwrap(), b"GET ");
        let unknown = api_json(api, "GET", &format!("/api/projects/{legacy_project}/exchanges?attribution_basis=unknown"), ROOT, &[], None).await;
        assert_eq!(unknown.as_array().unwrap().len(), 1);

        // New traffic into the same file carries its basis.
        api_json(api, "POST", "/api/projects/active", ROOT, &[], Some(serde_json::json!({ "project_id": legacy_project }))).await;
        let (target, _seen) = spawn_target().await;
        assert_eq!(via_proxy(node.proxy_addr, target, "/after-upgrade", None).await, 200);
        let row = exchange_for(api, &legacy_project, "/after-upgrade").await;
        assert_eq!(attribution(&row), tuple("proxy", "unattributed", "external", "unauthenticated"), "{row}");
        node.shutdown();
    });

    let conn = rusqlite::Connection::open(dir.join("legacy.db")).unwrap();
    let basis: Vec<(String, String)> = conn.prepare("SELECT id, attribution_basis FROM exchanges ORDER BY sequence_num").unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<Result<_, _>>().unwrap();
    assert_eq!(basis[0], ("legacy-1".to_string(), "unknown".to_string()));
    assert_eq!(basis[1].1, "unauthenticated");
    drop(conn);
    let _ = std::fs::remove_dir_all(&dir);
}

/// JSON written before the field existed (an older node's API, events or archives) reads back
/// with the `unknown` basis instead of failing.
#[test]
fn legacy_exchange_json_reads_back_with_unknown_basis() {
    let legacy = serde_json::json!({
        "id": "e1", "project_id": "p", "sequence_num": 1, "scheme": "http", "host": "h", "port": 80,
        "method": "GET", "path": "/", "query": "", "http_version": "HTTP/1.1", "status_code": 200,
        "content_type": "", "req_len": 0, "resp_len": 0, "duration_ms": 0, "source": "proxy",
        "actor_name": "browser", "actor_kind": "browser", "task_id": null, "parent_exchange_id": null,
        "in_scope": true, "intercepted": false, "modified": false, "is_websocket": false, "tags": [],
        "notes": "", "error_text": "", "attempt_state": "completed", "failure_stage": "", "transforms": [],
        "truncated": false, "created_at_ms": 0
    });
    let summary: spidertron_store::ExchangeSummary = serde_json::from_value(legacy).unwrap();
    assert_eq!(summary.attribution_basis, spidertron_core::attribution::AttributionBasis::Unknown);
    assert_eq!(summary.actor_name, "browser");
    let item: spidertron_core::interchange::ArchiveExchangeItem = serde_json::from_value(serde_json::json!({
        "id": "e1", "sequence_num": 1, "scheme": "http", "host": "h", "port": 80, "method": "GET", "path": "/",
        "query": "", "http_version": "HTTP/1.1", "status_code": null, "content_type": "", "duration_ms": 0,
        "req_raw_base64": "", "resp_raw_base64": "", "source": "proxy", "actor_name": "browser",
        "actor_kind": "browser", "task_id": null, "parent_exchange_id": null, "in_scope": true,
        "intercepted": false, "modified": false, "is_websocket": false, "tags": [], "notes": "",
        "error_text": "", "attempt_state": "completed", "failure_stage": "", "transforms": [],
        "truncated": false, "created_at_ms": 0
    })).unwrap();
    assert_eq!(item.attribution_basis, "");
    assert_eq!(spidertron_core::attribution::AttributionBasis::parse(&item.attribution_basis), spidertron_core::attribution::AttributionBasis::Unknown);
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
