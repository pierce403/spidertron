//! Local node discovery and agent credentials, driven through the real `spidertron` CLI.
//!
//! Every node here runs in-process on random loopback ports with an in-memory store, and the
//! CLI is pointed at a temporary discovery directory with `SPIDERTRON_NODES_DIR`, so nothing
//! touches the operator's home or a node on the default address.
//!
//! The CLI binary is located next to this test's target directory. `cargo test --workspace`
//! builds it; for a single-crate run build it first with `cargo build -p spidertron-cli`.

use serde_json::Value;
use spidertron_core::http::{decoded_body_view, find_header_end, parse_raw_response};
use spidertron_core::node_discovery::{self, DiscoveryConfig, NodeKind, NodeRecord, RECORD_FORMAT};
use spidertron_node::{NodeConfig, RunningNode};
use spidertron_proxy::wire::read_raw_http_response;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

async fn http_call(addr: std::net::SocketAddr, method: &str, path: &str, token: Option<&str>, body: Option<&str>) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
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

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("spidertron-discovery-{name}-{}", spidertron_core::attribution::new_id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

async fn start_node(root: &str, project: &str, discovery: Option<(&Path, NodeKind)>) -> RunningNode {
    RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(root.into()), upstream_proxy: None,
        default_project_name: project.into(), no_auto_update: true,
        discovery: discovery.map(|(dir, kind)| DiscoveryConfig { dir: dir.to_path_buf(), kind }),
    }).await.unwrap()
}

/// The `spidertron` binary from the same target directory as this test.
fn cli_binary() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    // target/<profile>/deps/<test> -> target/<profile>/spidertron
    let profile_dir = exe.parent().and_then(Path::parent).unwrap();
    let bin = profile_dir.join(format!("spidertron{}", std::env::consts::EXE_SUFFIX));
    assert!(bin.exists(), "{} is missing: run `cargo build -p spidertron-cli` first (cargo test --workspace builds it)", bin.display());
    bin
}

/// The CLI with no API URL, token or project from the environment, reading `nodes_dir`.
fn cli(nodes_dir: &Path) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(cli_binary());
    command.env("SPIDERTRON_NODES_DIR", nodes_dir)
        .env_remove("SPIDERTRON_API_URL").env_remove("SPIDERTRON_TOKEN").env_remove("SPIDERTRON_PROJECT")
        .env_remove("SPIDERTRON_ACTOR").env_remove("SPIDERTRON_ACTOR_KIND").env_remove("SPIDERTRON_TASK")
        .stdin(Stdio::null());
    command
}

async fn run(nodes_dir: &Path, args: &[&str]) -> (bool, String, String) {
    let out = cli(nodes_dir).args(args).output().await.expect("run spidertron");
    (out.status.success(), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string())
}

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("not JSON ({e}): {text}"))
}

/// A loopback origin that answers every request with `200 ok` and counts them.
async fn fixture_origin() -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break };
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, hits, task)
}

fn record_path(dir: &Path, node: &RunningNode) -> PathBuf {
    dir.join(format!("{}.json", node.runtime.instance_id))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_record_is_written_confirmed_updated_and_withdrawn() {
    let dir = scratch_dir("lifecycle");
    let root = "discovery-root-secret";
    let node = start_node(root, "lifecycle", Some((&dir, NodeKind::Daemon))).await;
    let path = record_path(&dir, &node);
    let text = std::fs::read_to_string(&path).expect("record written");
    assert!(!text.contains(root), "a record never carries a credential: {text}");
    let record: NodeRecord = serde_json::from_str(&text).unwrap();
    assert_eq!((record.format, record.pid, record.kind), (RECORD_FORMAT, std::process::id(), NodeKind::Daemon));
    assert_eq!(record.version, spidertron_core::build_info::VERSION);
    assert_eq!(record.api_url, format!("http://{}", node.api_addr));
    assert_eq!(record.proxy_addrs, vec![node.proxy_addr.to_string()]);
    assert_eq!(node.runtime.discovery_record().map(|(p, r)| (p, r.instance_id)), Some((path.clone(), node.runtime.instance_id.clone())));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // Health is open and answers with the same instance id; nothing else is revealed.
    let (status, body) = http_call(node.api_addr, "GET", "/api/health", None, None).await;
    assert_eq!(status, 200);
    assert_eq!(json(&body)["instance_id"], record.instance_id.as_str());
    assert!(!body.contains(root));

    // A second proxy listener appears in the record and leaves it when removed.
    let spec = node.runtime.add_listener(spidertron_core::routing::ListenerSpec {
        id: "second".into(), name: String::new(), listen_addr: "127.0.0.1:0".into(),
        invisible_mode: false, redirect_host: None, redirect_port: None, redirect_tls: None,
    }).await.unwrap();
    let widened: NodeRecord = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(widened.proxy_addrs.len(), 2, "{widened:?}");
    assert_eq!(widened.proxy_addrs[0], node.proxy_addr.to_string());
    node.runtime.remove_listener(&spec.id).unwrap();
    let narrowed: NodeRecord = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(narrowed.proxy_addrs, vec![node.proxy_addr.to_string()]);

    // Stale detection: an exited process is removed; a running process whose API answers
    // with another instance id is not live.
    let mut gone = record.clone();
    gone.instance_id = "exited-node".into();
    gone.pid = 0x3fff_fff0;
    let gone_path = node_discovery::write_record(&dir, &gone).unwrap();
    let mut imposter = record.clone();
    imposter.instance_id = "port-taken-over".into();
    node_discovery::write_record(&dir, &imposter).unwrap();
    let found = tokio::task::spawn_blocking({
        let dir = dir.clone();
        move || node_discovery::discover(&dir, Duration::from_secs(2))
    }).await.unwrap();
    assert_eq!(found.live.iter().map(|r| r.instance_id.as_str()).collect::<Vec<_>>(), vec![record.instance_id.as_str()]);
    assert_eq!(found.unconfirmed.iter().map(|r| r.instance_id.as_str()).collect::<Vec<_>>(), vec!["port-taken-over"]);
    assert_eq!(found.removed_stale, 1);
    assert!(!gone_path.exists());

    // A clean shutdown withdraws the record.
    node.shutdown();
    assert!(!path.exists(), "record removed on shutdown");

    // An in-process node without a discovery option writes nothing.
    let quiet_dir = scratch_dir("quiet");
    let quiet = start_node(root, "quiet", None).await;
    assert!(!quiet_dir.exists() && quiet.runtime.discovery_record().is_none());
    let (status, body) = http_call(quiet.api_addr, "GET", "/api/health", None, None).await;
    assert!(status == 200 && json(&body)["instance_id"] == quiet.runtime.instance_id.as_str());
    quiet.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_without_api_url_follows_the_discovery_rules() {
    let dir = scratch_dir("cli-rules");

    // None running: the CLI would use the old default address. (It is not contacted here,
    // because that address may belong to the operator's own node.)
    let (ok, out, err) = run(&dir, &["--json", "nodes"]).await;
    assert!(ok, "{err}");
    let listed = json(&out);
    assert_eq!(listed["nodes"], serde_json::json!([]));
    assert_eq!(listed["selected_api_url"], node_discovery::DEFAULT_API_URL);
    let (ok, out, _) = run(&dir, &["nodes"]).await;
    assert!(ok && out.contains("No running Spidertron node") && out.contains("http://127.0.0.1:8443"), "{out}");

    // Exactly one: it is used without --api-url, and a dead record beside it is cleaned up.
    let desktop = start_node("root-desktop", "desktop-project", Some((&dir, NodeKind::Desktop))).await;
    let mut dead: NodeRecord = serde_json::from_str(&std::fs::read_to_string(record_path(&dir, &desktop)).unwrap()).unwrap();
    dead.instance_id = "dead-one".into();
    dead.pid = 0x3fff_fff0;
    let dead_path = node_discovery::write_record(&dir, &dead).unwrap();
    let (ok, out, err) = run(&dir, &["--token", "root-desktop", "--json", "status"]).await;
    assert!(ok, "{err}");
    let status = json(&out);
    assert_eq!(status["node_id"], desktop.runtime.identity.node_id.as_str());
    assert_eq!(status["proxy_addr"], desktop.proxy_addr.to_string().as_str());
    assert!(err.is_empty(), "one node needs no note: {err}");
    assert!(!dead_path.exists());
    let (ok, out, err) = run(&dir, &["--json", "nodes"]).await;
    assert!(ok, "{err}");
    let listed = json(&out);
    assert_eq!(listed["nodes"].as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(listed["nodes"][0]["kind"], "desktop");
    assert_eq!(listed["nodes"][0]["selected"], true);
    assert_eq!(listed["nodes"][0]["default_address"], false);
    assert_eq!(listed["selected_api_url"], format!("http://{}", desktop.api_addr).as_str());
    assert!(!out.contains("root-desktop"));

    // Several and none on the default address: fail and list them; --api-url and the
    // environment variable still choose.
    let daemon = start_node("root-daemon", "daemon-project", Some((&dir, NodeKind::Daemon))).await;
    let (ok, _, err) = run(&dir, &["--token", "root-desktop", "status"]).await;
    assert!(!ok, "ambiguous must fail");
    assert!(err.contains("2 Spidertron nodes are running") && err.contains("--api-url") && err.contains("SPIDERTRON_API_URL"), "{err}");
    assert!(err.contains(&format!("http://{}", desktop.api_addr)) && err.contains(&format!("http://{}", daemon.api_addr)), "{err}");
    let (ok, out, _) = run(&dir, &["--json", "nodes"]).await;
    let listed = json(&out);
    assert!(ok && listed["nodes"].as_array().unwrap().len() == 2 && listed["selected_api_url"].is_null(), "{listed}");
    // Local commands that need no node still work.
    let (ok, out, err) = run(&dir, &["decode", "--input", "aGk=", "base64_decode"]).await;
    assert!(ok && out.trim() == "hi", "{out} {err}");
    let daemon_url = format!("http://{}", daemon.api_addr);
    let (ok, out, err) = run(&dir, &["--api-url", &daemon_url, "--token", "root-daemon", "--json", "status"]).await;
    assert!(ok, "{err}");
    assert_eq!(json(&out)["node_id"], daemon.runtime.identity.node_id.as_str());
    let out = cli(&dir).env("SPIDERTRON_API_URL", &daemon_url).args(["--token", "root-daemon", "--json", "status"]).output().await.unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let (ok, out, _) = run(&dir, &["--api-url", &daemon_url, "--json", "nodes"]).await;
    let listed = json(&out);
    assert!(ok && listed["selected_api_url"] == daemon_url.as_str() && listed["explicit_api_url"] == daemon_url.as_str(), "{listed}");

    // When the daemon stops, its record goes and the desktop is the only one again.
    daemon.shutdown();
    let (ok, out, err) = run(&dir, &["--token", "root-desktop", "--json", "status"]).await;
    assert!(ok, "{err}");
    assert_eq!(json(&out)["node_id"], desktop.runtime.identity.node_id.as_str());
    desktop.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Waits for a line that starts with `label` on a child's stdout, keeping what was read.
async fn read_until(lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>, seen: &mut String, label: &str) -> String {
    let wait = async {
        while let Some(line) = lines.next_line().await.unwrap() {
            seen.push_str(&line);
            seen.push('\n');
            if let Some(rest) = line.strip_prefix(label) {
                return rest.trim().to_string();
            }
        }
        panic!("no '{label}' line in: {seen}");
    };
    tokio::time::timeout(Duration::from_secs(30), wait).await.unwrap_or_else(|_| panic!("timed out waiting for '{label}'"))
}

/// R1 acceptance: the desktop node runs on dynamic ports; an agent pairs without knowing
/// them, the operator approves, and the agent's status, Replay, History and a three-request
/// Replay race group act in the desktop's project under the agent's name until revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_pairs_with_the_discovered_node_and_works_in_its_project_until_revoked() {
    let dir = scratch_dir("r1");
    let root = "r1-desktop-root";
    let node = start_node(root, "juice", Some((&dir, NodeKind::Desktop))).await;
    let api_url = format!("http://{}", node.api_addr);
    let project = node.runtime.proxy_ctx.current_project_id();
    let (origin_port, hits, origin) = fixture_origin().await;

    // The agent asks to pair with no --api-url and no token.
    let mut child = cli(&dir).args(["pair", "--name", "daybreak", "--wait-secs", "60"])
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut seen = String::new();
    let code = read_until(&mut lines, &mut seen, "Pairing code:").await;

    // The operator approves with the code, also without --api-url.
    let (ok, out, err) = run(&dir, &["--token", root, "--json", "pairing", "approve", &code]).await;
    assert!(ok, "{err}");
    let approved = json(&out);
    assert_eq!(approved["status"], "approved");
    let token_id = approved["token_id"].as_str().unwrap().to_string();

    let token = read_until(&mut lines, &mut seen, "Token:").await;
    while let Some(line) = lines.next_line().await.unwrap() {
        seen.push_str(&line);
        seen.push('\n');
    }
    let exit = child.wait().await.unwrap();
    assert!(exit.success(), "{seen}");
    assert!(token.starts_with("spdr_"), "{seen}");
    assert!(seen.contains(&format!("Paired with: desktop node v{} (instance {}) at {api_url}", spidertron_core::build_info::VERSION, node.runtime.instance_id)), "{seen}");
    assert!(seen.contains(&format!("Control API: {api_url} (pass --api-url {api_url} or set SPIDERTRON_API_URL={api_url})")), "{seen}");
    assert!(seen.contains(&format!("Proxy: {}", node.proxy_addr)), "{seen}");
    assert_eq!(seen.matches(&token).count(), 1, "the token is printed once: {seen}");
    assert!(!seen.contains(root));

    // As the agent: no --api-url; the actor it names is overridden by its credential.
    let agent = |args: &[&str]| {
        let mut full = vec!["--token", token.as_str(), "--project", project.as_str(), "--actor", "someone-else", "--actor-kind", "human", "--json"];
        full.extend_from_slice(args);
        full.into_iter().map(str::to_string).collect::<Vec<_>>()
    };
    let run_agent = |args: Vec<String>| {
        let dir = dir.clone();
        async move {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            run(&dir, &refs).await
        }
    };
    let (ok, out, err) = run_agent(agent(&["status"])).await;
    assert!(ok, "{err}");
    assert_eq!(json(&out)["active_project_id"], project.as_str());

    let raw = dir.join("request.txt");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&raw, format!("GET /api/Challenges/?from=agent HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n")).unwrap();
    let port_text = origin_port.to_string();
    let (ok, out, err) = run_agent(agent(&["replay", "--host", "127.0.0.1", "--port", &port_text, "--raw-file", raw.to_str().unwrap()])).await;
    assert!(ok, "{err}");
    assert_eq!(json(&out)["exchange"]["status_code"], 200, "{out}");

    let group = dir.join("race.json");
    let step = |n: u32| serde_json::json!({
        "id": "", "name": format!("like-{n}"), "target_host": "127.0.0.1", "target_port": origin_port,
        "raw_request_text": format!("GET /rest/products/1/reviews?like={n} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"),
    });
    std::fs::write(&group, serde_json::json!({
        "id": "", "project_id": "", "name": "multiple likes", "execution_mode": "parallel_last_byte_sync",
        "steps": [step(1), step(2), step(3)], "created_at_ms": 0, "updated_at_ms": 0,
    }).to_string()).unwrap();
    let (ok, out, err) = run_agent(agent(&["replay-groups", "save-json", group.to_str().unwrap()])).await;
    assert!(ok, "{err}");
    let group_id = json(&out)["id"].as_str().unwrap().to_string();
    let (ok, out, err) = run_agent(agent(&["replay-groups", "run", &group_id])).await;
    assert!(ok, "{err}");
    let ran = json(&out);
    assert_eq!(ran["executed_steps"], 3, "{ran}");
    assert!(ran["results"].as_array().unwrap().iter().all(|r| r["status_code"] == 200), "{ran}");
    assert_eq!(hits.load(Ordering::SeqCst), 4);

    let (ok, out, err) = run_agent(agent(&["history", "--host", "127.0.0.1", "--limit", "20"])).await;
    assert!(ok, "{err}");
    let rows = json(&out);
    let rows = rows.as_array().unwrap();
    let to_origin: Vec<&Value> = rows.iter().filter(|r| r["port"] == origin_port).collect();
    assert_eq!(to_origin.len(), 4, "{rows:?}");
    assert!(to_origin.iter().all(|r| r["actor_name"] == "daybreak" && r["actor_kind"] == "agent"), "{to_origin:?}");
    // The operator sees the same records and the agent's ledger entries in that project.
    let (ok, out, err) = run(&dir, &["--token", root, "--project", &project, "--json", "actions", "--filter-actor", "daybreak"]).await;
    assert!(ok, "{err}");
    let actions = json(&out);
    let kinds: Vec<&str> = actions.as_array().unwrap().iter().filter_map(|a| a["action_type"].as_str()).collect();
    assert!(kinds.contains(&"replay_group.run"), "{kinds:?}");
    assert!(!kinds.is_empty() && actions.as_array().unwrap().iter().all(|a| a["actor_name"] == "daybreak"), "{actions}");

    // Revocation: the agent's next requests fail.
    let (ok, _, err) = run(&dir, &["--token", root, "tokens", "revoke", &token_id]).await;
    assert!(ok, "{err}");
    let (ok, _, err) = run_agent(agent(&["status"])).await;
    assert!(!ok && err.contains("401") && err.contains("token_revoked"), "{err}");
    let (ok, _, err) = run_agent(agent(&["replay", "--host", "127.0.0.1", "--port", &port_text, "--raw-file", raw.to_str().unwrap()])).await;
    assert!(!ok && err.contains("401"), "{err}");
    assert_eq!(hits.load(Ordering::SeqCst), 4, "a revoked agent sends nothing");

    origin.abort();
    node.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// An operator-made credential is a paired credential in every respect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_minted_agent_credential_behaves_like_a_paired_one() {
    let dir = scratch_dir("minted");
    let root = "minted-root";
    let node = start_node(root, "minted", Some((&dir, NodeKind::Desktop))).await;
    let project = node.runtime.proxy_ctx.current_project_id();
    let (origin_port, hits, origin) = fixture_origin().await;

    // Plain output: the token alone on stdout; guidance (without the token) on stderr.
    let (ok, out, err) = run(&dir, &["--token", root, "agents", "create", "recon-bot", "--expires-in", "8h"]).await;
    assert!(ok, "{err}");
    let token = out.trim().to_string();
    assert!(token.starts_with("spdr_") && out.lines().count() == 1, "{out}");
    assert!(!err.contains(&token), "{err}");
    let api_url = format!("http://{}", node.api_addr);
    assert!(err.contains(&format!("SPIDERTRON_API_URL={api_url}")) && err.contains(&format!("SPIDERTRON_PROJECT={project}")), "{err}");
    assert!(err.contains("spidertron tokens revoke ") && err.contains(&node.proxy_addr.to_string()), "{err}");

    // JSON output for scripts; defaults are request_gen and the active project.
    let (ok, out, err) = run(&dir, &["--token", root, "--json", "agents", "create", "json-bot"]).await;
    assert!(ok, "{err}");
    let made = json(&out);
    assert_eq!((made["role"].as_str(), made["project_ids"].clone()), (Some("request_gen"), serde_json::json!([project])));
    let lifetime = made["expires_at_ms"].as_i64().unwrap() - spidertron_core::attribution::now_ms();
    assert!((86_000_000..=86_400_000).contains(&lifetime), "24 hours by default: {made}");
    assert_eq!(made["api_url"], api_url.as_str());

    // Refusals: no admin role, bad names, unknown projects, and only an admin may mint.
    let (ok, _, err) = run(&dir, &["--token", root, "agents", "create", "boss", "--role", "admin"]).await;
    assert!(!ok && err.contains("never has the admin role"), "{err}");
    let (ok, _, err) = run(&dir, &["--token", root, "agents", "create", "<b>"]).await;
    assert!(!ok && err.contains("invalid agent name"), "{err}");
    let (ok, _, err) = run(&dir, &["--token", root, "agents", "create", "x", "--projects", "nope"]).await;
    assert!(!ok && err.contains("unknown project"), "{err}");
    let (ok, _, err) = run(&dir, &["--token", &token, "agents", "create", "self-made"]).await;
    assert!(!ok && err.contains("403"), "{err}");
    let (ok, _, err) = run(&dir, &["--token", root, "agents", "create", "x", "--expires-in", "1w"]).await;
    assert!(!ok && err.contains("lifetime"), "{err}");

    // It is listed with the paired agents, with an 8 hour lifetime.
    let (ok, out, err) = run(&dir, &["--token", root, "--json", "agents", "list"]).await;
    assert!(ok, "{err}");
    let agents = json(&out);
    let entry = agents["agents"].as_array().unwrap().iter().find(|a| a["name"] == "recon-bot").cloned().expect("listed");
    assert_eq!((entry["state"].as_str(), entry["role"].as_str()), (Some("active"), Some("request_gen")));
    let eight_hours = entry["expires_at_ms"].as_i64().unwrap() - entry["created_at_ms"].as_i64().unwrap();
    // created_at and expires_at come from separate clock reads, so allow a few milliseconds.
    assert!((8 * 3600 * 1000 - 50..=8 * 3600 * 1000).contains(&eight_hours), "8 hours: {entry}");
    let token_id = entry["token_id"].as_str().unwrap().to_string();

    // Forced attribution: whatever actor it names, its traffic is its own.
    let raw = dir.join("minted-request.txt");
    std::fs::write(&raw, format!("GET /minted HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n")).unwrap();
    let port_text = origin_port.to_string();
    let replay = |tok: &str| {
        let args: Vec<String> = ["--token", tok, "--project", project.as_str(), "--actor", "operator", "--actor-kind", "human", "--json",
            "replay", "--host", "127.0.0.1", "--port", port_text.as_str(), "--raw-file", raw.to_str().unwrap()]
            .into_iter().map(str::to_string).collect();
        let dir = dir.clone();
        async move {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            run(&dir, &refs).await
        }
    };
    let (ok, out, err) = replay(&token).await;
    assert!(ok, "{err}");
    let exchange = json(&out)["exchange"].clone();
    assert_eq!((exchange["actor_name"].as_str(), exchange["actor_kind"].as_str()), (Some("recon-bot"), Some("agent")), "{exchange}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Scope confinement: with no Include rule a confined agent's request is recorded, not sent.
    let (ok, _, err) = run(&dir, &["--token", root, "agents", "scope", &project]).await;
    assert!(ok, "{err}");
    let (_, out, err) = replay(&token).await;
    assert!(out.contains("agent_scope") || err.contains("agent_scope"), "{out} {err}");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "a confined agent sends nothing out of scope");
    let (ok, _, err) = run(&dir, &["--token", root, "agents", "scope", &project, "--off"]).await;
    assert!(ok, "{err}");

    // Activity view knows it; the ledger records who made it.
    let (ok, out, err) = run(&dir, &["--token", root, "--json", "agents", "activity", "recon-bot"]).await;
    assert!(ok, "{err}");
    assert_eq!(json(&out)["known"], true);
    let (ok, out, err) = run(&dir, &["--token", root, "--project", &project, "--json", "actions", "--filter-actor", "cli-operator"]).await;
    assert!(ok, "{err}");
    assert!(json(&out).as_array().unwrap().iter().any(|a| a["action_type"] == "agents.create_credential" && a["target_id"] == token_id.as_str()), "{out}");

    // Revocation works the same way.
    let (ok, _, err) = run(&dir, &["--token", root, "tokens", "revoke", &token_id]).await;
    assert!(ok, "{err}");
    let (ok, _, err) = replay(&token).await;
    assert!(!ok && err.contains("token_revoked"), "{err}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let (ok, out, _) = run(&dir, &["--token", root, "--json", "agents", "list"]).await;
    assert!(ok && json(&out)["agents"].as_array().unwrap().iter().any(|a| a["name"] == "recon-bot" && a["state"] == "revoked"), "{out}");

    // The same route over HTTP: admin only, a lifetime of 0 means no expiry.
    let (status, body) = http_call(node.api_addr, "POST", "/api/agents", Some(root), Some(r#"{"name":"forever","expires_in_secs":0,"role":"read_only"}"#)).await;
    assert_eq!(status, 200, "{body}");
    let forever = json(&body);
    assert!(forever["expires_at_ms"].is_null() && forever["role"] == "read_only" && forever["token"].as_str().unwrap().starts_with("spdr_"), "{forever}");
    let (status, _) = http_call(node.api_addr, "POST", "/api/agents", None, Some(r#"{"name":"anon"}"#)).await;
    assert_eq!(status, 401);

    origin.abort();
    node.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
