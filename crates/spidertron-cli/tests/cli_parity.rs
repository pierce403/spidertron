use serde_json::Value;
use spidertron_node::{NodeConfig, RunningNode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;

async fn run_cli(api_url: &str, token: &str, args: &[&str]) -> (bool, String, String) {
    let bin = env!("CARGO_BIN_EXE_spidertron");
    let out = Command::new(bin)
        .arg("--api-url")
        .arg(api_url)
        .arg("--token")
        .arg(token)
        .arg("--actor")
        .arg("cli-e2e")
        .arg("--actor-kind")
        .arg("agent")
        .arg("--json")
        .args(args)
        .output()
        .await
        .expect("failed to run spidertron CLI binary");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn par28_authenticated_cli_workflow_parity_end_to_end() {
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
                let body = format!("cli-ok:{line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nServer: DemoServer/9.9\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let root_token = "cli-parity-root";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(root_token.into()),
        upstream_proxy: None,
        default_project_name: "cli-proj".into(),
        no_auto_update: true, discovery: None,
    })
    .await
    .unwrap();
    let api_url = format!("http://{}", node.api_addr);

    // 1. Admin mints a scoped `request_gen` token via CLI `tokens create`
    let (ok, out, err) = run_cli(
        &api_url,
        root_token,
        &[
            "tokens",
            "create",
            "--principal",
            "headless-runner",
            "--role",
            "request_gen",
            "--name",
            "CI Runner",
        ],
    )
    .await;
    assert!(ok, "tokens create failed: stderr={err} stdout={out}");
    let created: Value = serde_json::from_str(&out).unwrap();
    let scoped_tok = created["token"].as_str().unwrap().to_string();
    let scoped_id = created["credential"]["id"].as_str().unwrap().to_string();

    // 2. Scoped CLI checks status and gets authenticated principal + api_version
    let (ok, out, err) = run_cli(&api_url, &scoped_tok, &["status"]).await;
    assert!(ok, "status failed: {err}");
    let st: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(st["api_version"], "1");
    assert_eq!(st["authenticated_principal"], "headless-runner");
    assert_eq!(st["authenticated_role"], "request_gen");

    // 3. Create temp raw request & fuzz template files
    let tmp_dir = std::env::temp_dir().join(format!("spidertron_cli_par28_{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let req_path = tmp_dir.join("req.http");
    let fuzz_path = tmp_dir.join("fuzz.http");
    std::fs::write(
        &req_path,
        format!("GET /cli-check HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n"),
    )
    .unwrap();
    std::fs::write(
        &fuzz_path,
        format!("GET /fuzz?item=§0§ HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n"),
    )
    .unwrap();

    // 4. Persistent Replay session create + send + entries via CLI
    let (ok, out, err) = run_cli(
        &api_url,
        &scoped_tok,
        &[
            "replay-sessions",
            "create",
            "--name",
            "CLI Session",
            "--host",
            "127.0.0.1",
            "--port",
            &target_port.to_string(),
            "--raw-file",
            req_path.to_str().unwrap(),
        ],
    )
    .await;
    assert!(ok, "replay-sessions create failed: {err}");
    let rs_id = serde_json::from_str::<Value>(&out).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (ok, out, err) = run_cli(&api_url, &scoped_tok, &["replay-sessions", "send", &rs_id]).await;
    assert!(ok, "replay-sessions send failed: {err}");
    let entry: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(entry["status_code"], 200);
    assert!(entry["raw_response_text"].as_str().unwrap().contains("cli-ok:GET /cli-check"));

    let (ok, out, err) =
        run_cli(&api_url, &scoped_tok, &["replay-sessions", "entries", &rs_id]).await;
    assert!(ok, "replay-sessions entries failed: {err}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap().as_array().unwrap().len(), 1);

    // A recorded endpoint can be selected from CLI Site Map and crawled with the same branch API.
    let (ok, map_out, err) = run_cli(&api_url, root_token, &["sitemap"]).await;
    assert!(ok, "sitemap failed: {err}");
    let map: Value = serde_json::from_str(&map_out).unwrap();
    let host_id = map["roots"][0]["id"].as_str().unwrap();
    let (ok, crawl_out, err) = run_cli(&api_url, root_token, &[
        "sitemap-crawl", host_id, "--mode", "crawl-and-audit",
        "--audit-level", "passive", "--max-pages", "2", "--max-depth", "0",
        "--requests-per-second", "100",
    ]).await;
    assert!(ok, "sitemap-crawl failed: {err} {crawl_out}");
    let crawl: Value = serde_json::from_str(&crawl_out).unwrap();
    assert_eq!(crawl["status"], "completed", "{crawl}");
    assert_eq!(crawl["branch_path_prefix"], "/");
    assert_eq!(crawl["mode"], "crawl_and_audit");
    assert_eq!(crawl["pages_crawled"], 2);
    assert_eq!(crawl["audit_requests_sent"], 0);
    let (ok, _, err) = run_cli(&api_url, root_token, &[
        "sitemap-crawl", "http://other.invalid:80/", "--no-wait",
    ]).await;
    assert!(!ok);
    assert!(err.contains("404"), "{err}");

    let endpoint_id = map["roots"][0]["children"][0]["id"].as_str().unwrap();
    let (ok, audit_out, err) = run_cli(&api_url, root_token, &[
        "sitemap-audit", endpoint_id, "--audit-level", "passive",
        "--max-audit-items", "2", "--max-audit-requests", "10",
        "--requests-per-second", "100",
    ]).await;
    assert!(ok, "sitemap-audit failed: {err} {audit_out}");
    let audit: Value = serde_json::from_str(&audit_out).unwrap();
    assert_eq!(audit["status"], "completed", "{audit}");
    assert_eq!(audit["operation"], "selected_audit");
    assert_eq!(audit["selected_node_id"], endpoint_id);
    assert_eq!(audit["audit_items_total"], 1);
    assert_eq!(audit["audit_items_done"], 1);
    assert_eq!(audit["audit_requests_sent"], 0);
    let (ok, _, err) = run_cli(&api_url, root_token, &[
        "sitemap-audit", "http://other.invalid:80/", "--no-wait",
    ]).await;
    assert!(!ok);
    assert!(err.contains("404"), "{err}");

    // 5. Launch Fuzz job with Idempotency-Key via CLI + verify deduplication + results
    let (ok, out, err) = run_cli(
        &api_url,
        &scoped_tok,
        &[
            "--idempotency-key",
            "cli-fuzz-key-1",
            "fuzz",
            "start",
            "--name",
            "CLI Sniper",
            "--host",
            "127.0.0.1",
            "--port",
            &target_port.to_string(),
            "--template-file",
            fuzz_path.to_str().unwrap(),
            "--payload-set",
            "alpha,beta",
        ],
    )
    .await;
    assert!(ok, "fuzz start failed: {err}");
    let job1_id = serde_json::from_str::<Value>(&out).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (ok, out2, _) = run_cli(
        &api_url,
        &scoped_tok,
        &[
            "--idempotency-key",
            "cli-fuzz-key-1",
            "fuzz",
            "start",
            "--name",
            "CLI Sniper",
            "--host",
            "127.0.0.1",
            "--port",
            &target_port.to_string(),
            "--template-file",
            fuzz_path.to_str().unwrap(),
            "--payload-set",
            "alpha,beta",
        ],
    )
    .await;
    assert!(ok);
    let job2_id = serde_json::from_str::<Value>(&out2).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(job1_id, job2_id, "CLI --idempotency-key must deduplicate retries");

    // Wait briefly for the 2-request fuzz job to complete and inspect results via CLI
    for _ in 0..40 {
        let (ok, res_out, _) = run_cli(&api_url, &scoped_tok, &["fuzz", "results", &job1_id]).await;
        if ok {
            let arr = serde_json::from_str::<Value>(&res_out).unwrap();
            if arr.as_array().map(|a| a.len()).unwrap_or(0) >= 2 {
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let (ok, res_out, err) = run_cli(&api_url, &scoped_tok, &["fuzz", "results", &job1_id]).await;
    assert!(ok, "fuzz results failed: {err}");
    assert_eq!(serde_json::from_str::<Value>(&res_out).unwrap().as_array().unwrap().len(), 2);

    // 6. List passive findings emitted from the Replay response (`Server: DemoServer/9.9` banner) and triage via CLI
    let (ok, f_out, err) = run_cli(&api_url, &scoped_tok, &["findings", "list"]).await;
    assert!(ok, "findings list failed: {err}");
    let findings = serde_json::from_str::<Value>(&f_out).unwrap();
    let first_fid = findings.as_array().unwrap()[0]["id"].as_str().unwrap().to_string();
    let (ok, _, err) = run_cli(
        &api_url,
        &scoped_tok,
        &["findings", "set-status", &first_fid, "confirmed"],
    )
    .await;
    assert!(ok, "findings set-status failed: {err}");

    // 7. Query sequenced events via CLI `events --since 0`
    let (ok, ev_out, err) = run_cli(&api_url, &scoped_tok, &["events", "--since", "0"]).await;
    assert!(ok, "events failed: {err}");
    let ev_batch: Value = serde_json::from_str(&ev_out).unwrap();
    assert!(ev_batch["latest_seq"].as_u64().unwrap() >= 3);
    assert!(!ev_batch["events"].as_array().unwrap().is_empty());

    // 8. Scoped `request_gen` CLI cannot mint tokens (denied 403), then admin revokes it -> 401
    let (ok_deny, _, err_deny) = run_cli(&api_url, &scoped_tok, &["tokens", "list"]).await;
    assert!(!ok_deny);
    assert!(err_deny.contains("403"));

    let (ok, _, err) = run_cli(&api_url, root_token, &["tokens", "revoke", &scoped_id]).await;
    assert!(ok, "tokens revoke failed: {err}");

    let (ok_rev, _, err_rev) = run_cli(&api_url, &scoped_tok, &["status"]).await;
    assert!(!ok_rev);
    assert!(err_rev.contains("401"));
    assert!(err_rev.contains("token_revoked"));

    let _ = std::fs::remove_dir_all(&tmp_dir);
    target_task.abort();
    node.shutdown();
}

/// Runs the CLI as a new agent would: no token, plain text output.
async fn run_cli_plain(api_url: &str, token: Option<&str>, args: &[&str]) -> (bool, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_spidertron"));
    command.arg("--api-url").arg(api_url).env_remove("SPIDERTRON_TOKEN");
    if let Some(token) = token {
        command.arg("--token").arg(token);
    }
    let out = command.args(args).output().await.expect("failed to run spidertron CLI binary");
    (out.status.success(), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_pairing_prints_a_code_the_operator_approves_and_collects_the_token() {
    let root = "cli-pairing-root";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(), proxy_addr: "127.0.0.1:0".into(),
        db_path: None, database_url: None, auth_token: Some(root.into()),
        upstream_proxy: None, default_project_name: "cli-pairing".into(), no_auto_update: true, discovery: None,
    }).await.unwrap();
    let api_url = format!("http://{}", node.api_addr);
    let field = |out: &str, label: &str| out.lines().find_map(|line| line.strip_prefix(label)).map(|v| v.trim().to_string());

    // The agent asks without a token and is told what to show the operator.
    let (ok, out, err) = run_cli_plain(&api_url, None, &["pair", "--name", "cli-agent", "--wait-secs", "0"]).await;
    assert!(ok, "{err}");
    let code = field(&out, "Pairing code:").expect("pairing code");
    assert_eq!(code.chars().filter(|c| *c != '-').count(), 26, "{out}");
    assert!(out.contains("Show this code to the operator") && out.contains("Agent name:   cli-agent"), "{out}");
    let (id, secret) = (field(&out, "Request id:").unwrap(), field(&out, "Secret:").unwrap());

    // Collecting before a decision fails without revealing anything; a wrong secret is not found.
    let (ok, _, err) = run_cli_plain(&api_url, None, &["pair", "--request-id", &id, "--secret", &secret, "--wait-secs", "0"]).await;
    assert!(!ok && err.contains("still waiting for the operator"), "{err}");
    let (ok, _, err) = run_cli_plain(&api_url, None, &["pair", "--request-id", &id, "--secret", "spdp_wrong", "--wait-secs", "0"]).await;
    assert!(!ok && err.contains("404"), "{err}");

    // The operator sees name and code, and approves by typing the code in any case or grouping.
    let (ok, out, err) = run_cli(&api_url, root, &["pairing", "list"]).await;
    assert!(ok, "{err}");
    let listed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((listed["requests"][0]["agent_name"].as_str(), listed["requests"][0]["pairing_code"].as_str()), (Some("cli-agent"), Some(code.as_str())));
    assert!(!out.contains(&secret));
    let (ok, _, err) = run_cli(&api_url, root, &["pairing", "approve", &code[..11]]).await;
    assert!(!ok && err.contains("whole code must match"), "{err}");
    let (ok, _, err) = run_cli_plain(&api_url, None, &["pairing", "approve", &code]).await;
    assert!(!ok && err.contains("401"), "{err}");
    let typed = code.replace('-', " ").to_ascii_lowercase();
    let (ok, out, err) = run_cli(&api_url, root, &["pairing", "approve", &typed, "--role", "read_only"]).await;
    assert!(ok, "{err}");
    let approved: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((approved["status"].as_str(), approved["granted_role"].as_str()), (Some("approved"), Some("read_only")));
    let (ok, _, err) = run_cli(&api_url, root, &["pairing", "approve", &code]).await;
    assert!(!ok && err.contains("already approved"), "{err}");

    // The agent collects its token once and can use it.
    let (ok, out, err) = run_cli_plain(&api_url, None, &["pair", "--request-id", &id, "--secret", &secret]).await;
    assert!(ok, "{err}");
    let token = field(&out, "Token:").expect("token");
    assert!(token.starts_with("spdr_") && out.contains("Approved as read_only."), "{out}");
    // With an explicit --api-url the node is described from its own status, and no other
    // node is looked for.
    assert!(out.contains(&format!("Paired with: node {} v", node.runtime.identity.node_id)), "{out}");
    assert!(out.contains(&format!("Control API: {api_url} (pass --api-url {api_url}")) && out.contains(&format!("Proxy: {}", node.proxy_addr)), "{out}");
    assert_eq!(out.matches(&token).count(), 1, "{out}");
    let (ok, _, err) = run_cli_plain(&api_url, None, &["pair", "--request-id", &id, "--secret", &secret]).await;
    assert!(!ok && err.contains("already been collected"), "{err}");
    let (ok, _, err) = run_cli(&api_url, &token, &["status"]).await;
    assert!(ok, "{err}");
    let (ok, _, err) = run_cli(&api_url, &token, &["pairing", "list"]).await;
    assert!(!ok && err.contains("403"), "{err}");

    // Policy from the CLI; a waiting `pair` returns the token as soon as the policy approves.
    let (ok, out, err) = run_cli(&api_url, root, &["pairing", "policy", "--mode", "auto-approve", "--token-lifetime-secs", "900"]).await;
    assert!(ok, "{err}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap(), serde_json::json!({"mode": "auto_approve", "role": "request_gen", "token_lifetime_secs": 900, "auto_approve_project_ids": []}));
    let (ok, out, err) = run_cli_plain(&api_url, None, &["--json", "pair", "--name", "auto-agent", "--wait-secs", "30"]).await;
    assert!(ok, "{err}");
    let first: Value = serde_json::from_str(out.lines().next().unwrap()).unwrap();
    assert_eq!((first["status"].as_str(), first["token"].is_null()), (Some("approved"), true), "{out}");
    let rest: Value = serde_json::from_str(&out[out.find('\n').unwrap()..]).unwrap();
    assert!(rest["token"].as_str().unwrap().starts_with("spdr_") && rest["granted_role"] == "request_gen", "{rest}");
    let (ok, _, err) = run_cli(&api_url, root, &["pairing", "policy", "--mode", "auto-reject"]).await;
    assert!(ok, "{err}");
    let (ok, _, err) = run_cli_plain(&api_url, None, &["pair", "--name", "late-agent", "--wait-secs", "30"]).await;
    assert!(!ok && err.contains("pairing request was rejected"), "{err}");
    let (ok, _, err) = run_cli(&api_url, root, &["pairing", "policy", "--mode", "sometimes"]).await;
    assert!(!ok, "{err}");

    // With the operator token the CLI sets up a project, lets it be granted without asking
    // and makes tokens permanent; an agent then asks for that project by name.
    let (ok, out, err) = run_cli(&api_url, root, &["projects", "create", "beta"]).await;
    assert!(ok, "{err}");
    let beta = serde_json::from_str::<Value>(&out).unwrap()["id"].as_str().unwrap().to_string();
    let (ok, out, err) = run_cli(&api_url, root, &["pairing", "policy", "--mode", "ask", "--no-expiry", "--auto-approve-projects", "BETA"]).await;
    assert!(ok, "{err}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap(),
        serde_json::json!({"mode": "ask", "role": "request_gen", "token_lifetime_secs": null, "auto_approve_project_ids": [beta]}));
    let (ok, _, err) = run_cli(&api_url, root, &["pairing", "policy", "--auto-approve-projects", "nope"]).await;
    assert!(!ok && err.contains("unknown project"), "{err}");
    let (ok, out, err) = run_cli_plain(&api_url, None, &["pair", "--name", "multi", "--projects", "beta", "--wait-secs", "30"]).await;
    assert!(ok, "{err}");
    let multi = field(&out, "Token:").expect("token");
    assert!(out.contains(&format!("Projects: {beta}")), "{out}");

    // The agent asks for a second project on the same token; that one waits for the operator.
    let (ok, _, err) = run_cli_plain(&api_url, None, &["pair", "--add-to-token", "--projects", "cli-pairing", "--wait-secs", "0"]).await;
    assert!(!ok && err.contains("needs the agent's own token"), "{err}");
    let (ok, out, err) = run_cli_plain(&api_url, Some(&multi), &["pair", "--add-to-token", "--projects", "cli-pairing", "--wait-secs", "0"]).await;
    assert!(ok, "{err}");
    assert!(out.contains("Agent name:   multi"), "{out}");
    let (more_code, more_id, more_secret) = (field(&out, "Pairing code:").unwrap(), field(&out, "Request id:").unwrap(), field(&out, "Secret:").unwrap());
    let (ok, _, err) = run_cli(&api_url, root, &["pairing", "approve", &more_code]).await;
    assert!(ok, "{err}");
    let (ok, out, err) = run_cli_plain(&api_url, None, &["pair", "--request-id", &more_id, "--secret", &more_secret]).await;
    assert!(ok && out.contains("Your existing token now also covers"), "{out} {err}");

    // Agents from the operator side: list, confine, inspect, take a project away.
    let (ok, out, err) = run_cli(&api_url, root, &["agents", "list"]).await;
    assert!(ok, "{err}");
    let agents: Value = serde_json::from_str(&out).unwrap();
    let entry = agents["agents"].as_array().unwrap().iter().find(|a| a["name"] == "multi").unwrap();
    assert_eq!((entry["project_ids"].as_array().unwrap().len(), entry["expires_at_ms"].is_null(), entry["state"].as_str()), (2, true, Some("active")), "{entry}");
    let (ok, _, err) = run_cli(&api_url, &multi, &["agents", "list"]).await;
    assert!(!ok && err.contains("403"), "{err}");
    let (ok, out, err) = run_cli(&api_url, root, &["agents", "scope", "beta"]).await;
    assert!(ok, "{err}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["scope_enforced_project_ids"], serde_json::json!([beta]));
    let (ok, out, err) = run_cli(&api_url, &multi, &["--project", &beta, "tasks", "create", "enumerate endpoints"]).await;
    assert!(ok, "{out} {err}");
    let (ok, out, err) = run_cli(&api_url, root, &["agents", "activity", "multi"]).await;
    assert!(ok, "{err}");
    let activity: Value = serde_json::from_str(&out).unwrap();
    let in_beta = activity["projects"].as_array().unwrap().iter().find(|p| p["project_id"] == beta.as_str()).unwrap();
    assert_eq!((in_beta["scope_enforced"].as_bool(), in_beta["tasks"][0]["title"].as_str()), (Some(true), Some("enumerate endpoints")), "{in_beta}");
    let (ok, out, err) = run_cli(&api_url, root, &["agents", "scope", "beta", "--off"]).await;
    assert!(ok && serde_json::from_str::<Value>(&out).unwrap()["scope_enforced_project_ids"] == serde_json::json!([]), "{out} {err}");
    let (ok, out, err) = run_cli(&api_url, root, &["agents", "remove-project", "multi", "beta"]).await;
    assert!(ok, "{err}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["project_ids"].as_array().unwrap().len(), 1, "{out}");
    node.shutdown();
}
