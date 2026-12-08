//! C1 public-source research: scoped API roles, durable citations, and target-history isolation.

use serde_json::{json, Value};
use spidertron_core::http::{decoded_body_view, find_header_end, parse_raw_response};
use spidertron_node::{NodeConfig, RunningNode};
use spidertron_proxy::wire::read_raw_http_response;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct OperatorResearchEnv {
    domains: Option<std::ffi::OsString>,
    private: Option<std::ffi::OsString>,
}

impl OperatorResearchEnv {
    fn reset() -> Self {
        let domains = std::env::var_os("SPIDERTRON_RESEARCH_DOMAINS");
        let private = std::env::var_os("SPIDERTRON_RESEARCH_ALLOW_PRIVATE_NETWORKS");
        std::env::remove_var("SPIDERTRON_RESEARCH_DOMAINS");
        std::env::remove_var("SPIDERTRON_RESEARCH_ALLOW_PRIVATE_NETWORKS");
        Self { domains, private }
    }
}

impl Drop for OperatorResearchEnv {
    fn drop(&mut self) {
        match &self.domains {
            Some(value) => std::env::set_var("SPIDERTRON_RESEARCH_DOMAINS", value),
            None => std::env::remove_var("SPIDERTRON_RESEARCH_DOMAINS"),
        }
        match &self.private {
            Some(value) => std::env::set_var("SPIDERTRON_RESEARCH_ALLOW_PRIVATE_NETWORKS", value),
            None => std::env::remove_var("SPIDERTRON_RESEARCH_ALLOW_PRIVATE_NETWORKS"),
        }
    }
}

async fn http_call(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    body: Option<&str>,
) -> (u16, String) {
    http_call_attributed(addr, method, path, token, None, None, body).await
}

async fn http_call_attributed(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    actor: Option<&str>,
    task: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n"
    );
    if let Some(actor) = actor {
        request.push_str(&format!(
            "X-Spidertron-Actor: {actor}\r\nX-Spidertron-Actor-Kind: human\r\n"
        ));
    }
    if let Some(task) = task {
        request.push_str(&format!("X-Spidertron-Task: {task}\r\n"));
    }
    if let Some(body) = body {
        request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ));
    } else {
        request.push_str("\r\n");
    }
    stream.write_all(request.as_bytes()).await.unwrap();
    let raw = read_raw_http_response(&mut stream, &mut Vec::new(), method)
        .await
        .unwrap();
    let parsed = parse_raw_response(&raw).unwrap();
    let offset = find_header_end(&raw)
        .map(|(_, o, _)| o)
        .unwrap_or(raw.len());
    (
        parsed.status_code,
        String::from_utf8_lossy(&decoded_body_view(&raw, &parsed.headers, offset)).into_owned(),
    )
}

fn as_json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("not JSON ({e}): {text}"))
}

async fn fixture() -> (u16, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0u8; 2048];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&chunk[..n]),
                    }
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8(request).unwrap());
                let body = b"<html><title>Public Fixture Advisory</title></html>";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
                socket.write_all(body).await.unwrap();
            });
        }
    });
    (port, requests, task)
}

fn empty_exchanges(value: &Value) -> bool {
    value.as_array().is_some_and(Vec::is_empty)
        || value["exchanges"].as_array().is_some_and(Vec::is_empty)
}

#[tokio::test]
async fn research_is_scoped_durable_and_never_enters_target_history() {
    let _operator_env = OperatorResearchEnv::reset();
    let (source_port, requests, fixture_task) = fixture().await;
    let temp = std::env::temp_dir().join(format!(
        "spidertron-c1-research-{}",
        spidertron_core::attribution::new_id()
    ));
    std::fs::create_dir_all(&temp).unwrap();
    let db = temp.join("research.db");
    let root = "c1-root-token";

    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: Some(db.clone()),
        database_url: None,
        auth_token: Some(root.into()),
        upstream_proxy: None,
        default_project_name: "research-target".into(),
        no_auto_update: true,
        discovery: None,
    })
    .await
    .unwrap();
    let (status, body) = http_call(node.api_addr, "GET", "/api/status", root, None).await;
    assert_eq!(status, 200, "{body}");
    let pid = as_json(&body)["active_project_id"]
        .as_str()
        .unwrap()
        .to_string();

    let mint = |role: &str, principal: &str| {
        json!({"name": principal, "principal": principal, "role": role, "project_ids": [&pid]})
            .to_string()
    };
    let (status, body) = http_call(
        node.api_addr,
        "POST",
        "/api/agents",
        root,
        Some(
            &json!({
                "name": "c1-researcher",
                "role": "request_gen",
                "projects": [&pid],
                "expires_in_secs": 0
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let request_token = as_json(&body)["token"].as_str().unwrap().to_string();
    let (status, body) = http_call(
        node.api_addr,
        "POST",
        "/api/tokens",
        root,
        Some(&mint("read_only", "c1-auditor")),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let read_token = as_json(&body)["token"].as_str().unwrap().to_string();
    let tasks_route = format!("/api/projects/{pid}/tasks");
    let (status, body) = http_call(
        node.api_addr,
        "POST",
        &tasks_route,
        root,
        Some(r#"{"title":"C1 public research"}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let task_id = as_json(&body)["id"].as_str().unwrap().to_string();

    let run_body = json!({
        "enabled": true,
        "allowed_domains": ["127.0.0.1"],
        "sources": [format!("http://127.0.0.1:{source_port}/advisory")],
        "allow_private_networks": true,
        "max_bytes_per_source": 4096,
        "max_total_bytes": 4096,
        "timeout_ms": 2000
    })
    .to_string();
    let route = format!("/api/projects/{pid}/research/runs");
    let (status, unapproved) = http_call(
        node.api_addr,
        "POST",
        &route,
        &request_token,
        Some(&run_body),
    )
    .await;
    assert_eq!(status, 403, "caller self-approved research: {unapproved}");
    assert!(
        requests.lock().unwrap().is_empty(),
        "unapproved source was fetched"
    );

    std::env::set_var("SPIDERTRON_RESEARCH_DOMAINS", "other.example");
    let (status, unapproved) = http_call(
        node.api_addr,
        "POST",
        &route,
        &request_token,
        Some(&run_body),
    )
    .await;
    assert_eq!(
        status, 403,
        "operator-approved domain was bypassed: {unapproved}"
    );
    assert!(
        requests.lock().unwrap().is_empty(),
        "unapproved domain was fetched"
    );

    std::env::set_var("SPIDERTRON_RESEARCH_DOMAINS", "127.0.0.1");
    let (status, unapproved) = http_call(
        node.api_addr,
        "POST",
        &route,
        &request_token,
        Some(&run_body),
    )
    .await;
    assert_eq!(
        status, 403,
        "private-network approval was bypassed: {unapproved}"
    );
    assert!(
        requests.lock().unwrap().is_empty(),
        "unapproved private source was fetched"
    );
    std::env::set_var("SPIDERTRON_RESEARCH_ALLOW_PRIVATE_NETWORKS", "true");

    let (status, denied) =
        http_call(node.api_addr, "POST", &route, &read_token, Some(&run_body)).await;
    assert_eq!(
        status, 403,
        "read-only unexpectedly started research: {denied}"
    );
    assert!(
        requests.lock().unwrap().is_empty(),
        "denied call reached source"
    );

    let mut handles = Vec::new();
    let api_addr = node.api_addr;
    for _ in 0..8 {
        let route = route.clone();
        let token = request_token.clone();
        let body = run_body.clone();
        let task_id = task_id.clone();
        handles.push(tokio::spawn(async move {
            http_call_attributed(
                api_addr,
                "POST",
                &route,
                &token,
                Some("forged-operator-name"),
                Some(&task_id),
                Some(&body),
            )
            .await
        }));
    }
    let mut run_ids = HashSet::new();
    for handle in handles {
        let (status, body) = handle.await.unwrap();
        assert_eq!(status, 200, "{body}");
        let run = as_json(&body);
        assert_eq!(run["citations"].as_array().unwrap().len(), 1, "{run}");
        assert_eq!(run["citations"][0]["title"], "Public Fixture Advisory");
        assert_eq!(run["errors"].as_array().unwrap().len(), 0, "{run}");
        assert_eq!(
            run["actor_name"], "c1-researcher",
            "paired identity was forgeable: {run}"
        );
        assert_eq!(run["actor_kind"], "agent");
        assert_eq!(run["attribution_basis"], "agent_token");
        assert_eq!(run["task_id"], task_id);
        assert!(
            run_ids.insert(run["id"].as_str().unwrap().to_string()),
            "duplicate run id: {run}"
        );
    }
    assert_eq!(run_ids.len(), 8);
    assert_eq!(
        requests.lock().unwrap().len(),
        8,
        "each accepted run must fetch once"
    );
    let source_request = requests.lock().unwrap().first().cloned().unwrap();
    assert!(source_request.starts_with("GET /advisory HTTP/1.1\r\n"));
    assert!(source_request.contains("User-Agent: Spidertron-Public-Research/1\r\n"));
    assert!(!source_request
        .to_ascii_lowercase()
        .contains("authorization:"));
    assert!(!source_request.to_ascii_lowercase().contains("cookie:"));

    let actions_path = format!("/api/projects/{pid}/actions?actor_name=c1-researcher&limit=50");
    let (status, body) = http_call(node.api_addr, "GET", &actions_path, &read_token, None).await;
    assert_eq!(status, 200, "{body}");
    let actions = as_json(&body);
    let research_actions: Vec<_> = actions
        .as_array()
        .unwrap()
        .iter()
        .filter(|action| action["action_type"] == "research.run")
        .collect();
    assert_eq!(research_actions.len(), 8, "{actions}");
    for action in research_actions {
        assert_eq!(action["actor_name"], "c1-researcher");
        assert_eq!(action["actor_kind"], "agent");
        assert_eq!(action["task_id"], task_id);
        assert_eq!(action["details"]["attribution_basis"], "agent_token");
        assert_eq!(action["details"]["status"], "completed");
        assert_eq!(action["details"]["source_count"], 1);
        assert_eq!(action["details"]["citation_count"], 1);
        assert_eq!(action["details"]["error_count"], 0);
        assert!(action["details"]["total_bytes"].as_u64().unwrap() > 0);
        let serialized = action.to_string();
        assert!(
            !serialized.contains("/advisory"),
            "action leaked a fetched URL: {action}"
        );
        assert!(
            !serialized.contains("Public Fixture Advisory"),
            "action leaked fetched content: {action}"
        );
        assert!(
            !serialized.contains(&request_token),
            "action leaked its credential: {action}"
        );
    }

    let history = format!("/api/projects/{pid}/exchanges?limit=50");
    let (status, body) = http_call(node.api_addr, "GET", &history, &read_token, None).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        empty_exchanges(&as_json(&body)),
        "research leaked into target History: {body}"
    );
    node.shutdown();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let restarted = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: Some(db.clone()),
        database_url: None,
        auth_token: Some(root.into()),
        upstream_proxy: None,
        default_project_name: "research-target".into(),
        no_auto_update: true,
        discovery: None,
    })
    .await
    .unwrap();
    let (status, body) = http_call(restarted.api_addr, "GET", &route, &read_token, None).await;
    assert_eq!(
        status, 200,
        "scoped token or ledger did not survive restart: {body}"
    );
    let runs = as_json(&body);
    let persisted = runs["runs"].as_array().unwrap();
    assert_eq!(persisted.len(), 8, "concurrent append lost a run: {runs}");
    let persisted_ids: HashSet<_> = persisted
        .iter()
        .map(|run| run["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        persisted_ids.len(),
        8,
        "durable ledger contains duplicate ids: {runs}"
    );
    assert!(
        run_ids.iter().all(|id| persisted_ids.contains(id.as_str())),
        "a completed run was not persisted: {runs}"
    );
    assert!(persisted
        .iter()
        .all(|run| run["citations"][0]["title"] == "Public Fixture Advisory"));
    let (status, body) = http_call(restarted.api_addr, "GET", &history, &read_token, None).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        empty_exchanges(&as_json(&body)),
        "restart introduced target History: {body}"
    );

    // A failed oversized source reserves its full allowance. A second source must not turn a
    // 16-byte run budget into two 16-byte reads merely because the first produced no citation.
    let request_count = requests.lock().unwrap().len();
    let over_budget = json!({
        "enabled": true,
        "allowed_domains": ["127.0.0.1"],
        "sources": [
            format!("http://127.0.0.1:{source_port}/oversized-one"),
            format!("http://127.0.0.1:{source_port}/oversized-two")
        ],
        "allow_private_networks": true,
        "max_bytes_per_source": 16,
        "max_total_bytes": 16,
        "timeout_ms": 2000
    })
    .to_string();
    let (status, body) = http_call(
        restarted.api_addr,
        "POST",
        &route,
        &request_token,
        Some(&over_budget),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let over_budget_run = as_json(&body);
    assert_eq!(over_budget_run["total_bytes"], 0, "{over_budget_run}");
    assert_eq!(
        over_budget_run["budget_charged_bytes"], 16,
        "{over_budget_run}"
    );
    assert!(over_budget_run["citations"].as_array().unwrap().is_empty());
    assert_eq!(requests.lock().unwrap().len(), request_count + 1);

    // A malformed ledger must fail closed on both read and append. The POST may fetch its
    // source, but it must never replace the pre-existing ledger with a fresh singleton list.
    let conn = rusqlite::Connection::open(&db).unwrap();
    let ledger_key = format!("research_ledger:{pid}");
    conn.execute(
        "UPDATE node_meta SET value = ?1 WHERE key = ?2",
        rusqlite::params!["{invalid-json", ledger_key],
    )
    .unwrap();
    let (status, body) = http_call(restarted.api_addr, "GET", &route, &read_token, None).await;
    assert_eq!(status, 500, "{body}");
    assert_eq!(as_json(&body)["error"], "research_ledger_failed");
    let (status, body) = http_call(
        restarted.api_addr,
        "POST",
        &route,
        &request_token,
        Some(&run_body),
    )
    .await;
    assert_eq!(status, 500, "{body}");
    assert_eq!(as_json(&body)["error"], "research_ledger_failed");
    let after: String = conn
        .query_row(
            "SELECT value FROM node_meta WHERE key = ?1",
            [&ledger_key],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(after, "{invalid-json");
    drop(conn);

    restarted.shutdown();
    fixture_task.abort();
    let _ = std::fs::remove_dir_all(temp);
}
