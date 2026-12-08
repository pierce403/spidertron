//! Captured Authorization JWT -> forge -> Replay, using only a local loopback target.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use spidertron_core::jwt_forge;
use spidertron_node::{NodeConfig, RunningNode};
use spidertron_proxy::wire::read_raw_http_request;
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::process::Command;

async fn cli(api_url: &str, credential: &str, args: &[&str]) -> (bool, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_spidertron"))
        .arg("--api-url")
        .arg(api_url)
        .arg("--token")
        .arg(credential)
        .arg("--actor")
        .arg("jwt-fixture")
        .arg("--actor-kind")
        .arg("agent")
        .arg("--json")
        .args(args)
        .output()
        .await
        .unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captured_jwt_forge_replay_preserves_wire_lineage_and_secret_safe_output() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = target.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let target_seen = Arc::clone(&seen);
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = target.accept().await {
            let mut leftover = Vec::new();
            let raw = read_raw_http_request(&mut stream, &mut leftover)
                .await
                .unwrap()
                .unwrap();
            target_seen.lock().unwrap().push(raw);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        }
    });

    let root = "jwt-replay-fixture-root";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(root.into()),
        upstream_proxy: None,
        default_project_name: "jwt-replay".into(),
        no_auto_update: true,
        discovery: None,
    })
    .await
    .unwrap();
    let api_url = format!("http://{}", node.api_addr);
    let pid = node.runtime.proxy_ctx.current_project_id();
    let seed = format!(
        "{}.{}.x",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256"}"#),
        URL_SAFE_NO_PAD.encode(br#"{"data":{"email":"user@example.test"}}"#),
    );
    let raw = format!(
        "POST /jwt HTTP/1.1\r\nHoST: 127.0.0.1:{port}\r\naUtHoRiZaTiOn:\tBeArEr  {seed} \t\r\nX-Duplicate: one\r\nX-Duplicate: two\r\nContent-Length: 3\r\nConnection: close\r\n\r\n"
    );
    let mut raw = raw.into_bytes();
    raw.extend_from_slice(b"\x00\xff\x7f");
    let tmp = std::env::temp_dir().join(format!(
        "spidertron_jwt_replay_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&tmp).unwrap();
    let raw_path = tmp.join("request.http");
    std::fs::write(&raw_path, &raw).unwrap();
    let (ok, out, err) = cli(
        &api_url,
        root,
        &[
            "replay",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--raw-file",
            raw_path.to_str().unwrap(),
            "--no-auto-cl",
        ],
    )
    .await;
    assert!(ok, "seed Replay: {err}");
    let seed_result: Value = serde_json::from_str(&out).unwrap();
    let source_id = seed_result["exchange"]["id"].as_str().unwrap();
    let (ok, out, err) = cli(
        &api_url,
        root,
        &[
            "tokens",
            "create",
            "--principal",
            "jwt-agent",
            "--role",
            "request_gen",
            "--name",
            "JWT agent",
        ],
    )
    .await;
    assert!(ok, "request_gen token: {err}");
    let agent_token = serde_json::from_str::<Value>(&out).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    // The CLI uses the API's atomic captured-request operation. No token is in process args.
    let (ok, out, err) = cli(
        &api_url,
        &agent_token,
        &[
            "jwt",
            "forge-replay",
            source_id,
            "--alg",
            "NoNe",
            "--set",
            "data.email=admin@example.test",
        ],
    )
    .await;
    assert!(ok, "unsigned Replay: {err}");
    let unsigned: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(unsigned["status_code"], 200);
    assert_eq!(unsigned["source_exchange_id"], source_id);
    assert!(!out.contains(&seed) && !err.contains(&seed));

    // A PEM's final newline is part of the HMAC key. The CLI reads file: as exact bytes.
    let fixture_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../spidertron-core/tests/fixtures/jwt");
    let public_path = fixture_dir.join("rfc7515_a2_public.pem");
    let private_path = fixture_dir.join("rfc7515_a2_private_pkcs8.pem");
    let public_spec = format!("file:{}", public_path.display());
    let private_spec = format!("file:{}", private_path.display());
    let (ok, out, err) = cli(
        &api_url,
        &agent_token,
        &[
            "jwt",
            "forge-replay",
            source_id,
            "--alg",
            "HS256",
            "--key",
            &public_spec,
            "--set",
            "data.email=admin@example.test",
        ],
    )
    .await;
    assert!(ok, "HMAC Replay: {err}");
    let hmac: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(hmac["status_code"], 200);
    assert!(!out.contains(&seed) && !out.contains("PRIVATE KEY") && !err.contains(&seed));

    let (ok, out, err) = cli(
        &api_url,
        &agent_token,
        &[
            "jwt",
            "forge-replay",
            source_id,
            "--alg",
            "RS256",
            "--key",
            &private_spec,
            "--set",
            "data.email=admin@example.test",
        ],
    )
    .await;
    assert!(ok, "RSA Replay: {err}");
    let rsa: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rsa["status_code"], 200);
    assert!(!out.contains(&seed) && !out.contains("PRIVATE KEY") && !err.contains(&seed));

    let observed = seen.lock().unwrap().clone();
    assert_eq!(
        observed.len(),
        4,
        "each accepted operation sends exactly one request"
    );
    assert_eq!(observed[0], raw);
    let public_key = std::fs::read(&public_path).unwrap();
    for (i, result) in [unsigned, hmac, rsa].iter().enumerate() {
        let id = result["replay_exchange_id"].as_str().unwrap();
        let detail = node.runtime.store.get_exchange(&pid, id).unwrap().unwrap();
        assert_eq!(
            detail.summary.parent_exchange_id.as_deref(),
            Some(source_id)
        );
        assert_eq!(detail.summary.project_id, pid);
        assert_eq!(detail.summary.source.as_str(), "replay");
        assert_eq!(detail.summary.actor_name, "jwt-fixture");
        assert_eq!(detail.summary.attribution_basis.as_str(), "operator_claim");
        assert_eq!(detail.req_raw, observed[i + 1]);
        let range = jwt_forge::bearer_token_range(&detail.req_raw).unwrap();
        let token = std::str::from_utf8(&detail.req_raw[range.clone()]).unwrap();
        assert_eq!(
            detail.req_raw,
            jwt_forge::replace_bearer_token(
                &raw,
                jwt_forge::bearer_token_range(&raw).unwrap(),
                token
            )
        );
        let decoded = jwt_forge::decode(token).unwrap();
        assert_eq!(
            decoded.payload_json.unwrap()["data"]["email"],
            "admin@example.test"
        );
        match i {
            0 => {
                assert_eq!(decoded.header["alg"], "NoNe");
                assert!(token.ends_with('.'));
            }
            1 => {
                assert_eq!(decoded.header["alg"], "HS256");
                assert!(jwt_forge::verify(token, &public_key).unwrap().valid);
            }
            _ => {
                assert_eq!(decoded.header["alg"], "RS256");
                assert!(jwt_forge::verify(token, &public_key).unwrap().valid);
            }
        }
    }

    // Bad source JWT fails before target traffic, and routine error output stays redacted.
    let secret_edit = "private-edit-value-without-equals";
    let (ok, out, err) = cli(
        &api_url,
        root,
        &[
            "jwt",
            "forge-replay",
            source_id,
            "--alg",
            "none",
            "--set",
            secret_edit,
        ],
    )
    .await;
    assert!(
        !ok && err.contains("invalid set path=value edit"),
        "{out} {err}"
    );
    assert!(!err.contains(&seed) && !err.contains(secret_edit));
    let bad_key = tmp.join("invalid-private-key.pem");
    std::fs::write(&bad_key, b"TOP_SECRET_TEST_KEY").unwrap();
    let bad_key_spec = format!("file:{}", bad_key.display());
    let (ok, out, err) = cli(
        &api_url,
        root,
        &[
            "jwt",
            "forge-replay",
            source_id,
            "--alg",
            "RS256",
            "--key",
            &bad_key_spec,
        ],
    )
    .await;
    assert!(
        !ok && err.contains("JWT edit or signing failed"),
        "{out} {err}"
    );
    assert!(!err.contains("TOP_SECRET_TEST_KEY") && !err.contains(&seed));
    let oversized_key = tmp.join("oversized-key.bin");
    std::fs::write(&oversized_key, vec![b'k'; 64 * 1024 + 1]).unwrap();
    let oversized_key_spec = format!("file:{}", oversized_key.display());
    let (ok, out, err) = cli(
        &api_url,
        root,
        &[
            "jwt",
            "forge-replay",
            source_id,
            "--alg",
            "HS256",
            "--key",
            &oversized_key_spec,
        ],
    )
    .await;
    assert!(!ok && err.contains("size limit"), "{out} {err}");
    assert_eq!(seen.lock().unwrap().len(), 4);
    let (ok, out, err) = cli(
        &api_url,
        root,
        &[
            "tokens",
            "create",
            "--principal",
            "jwt-reader",
            "--role",
            "read_only",
            "--name",
            "JWT reader",
        ],
    )
    .await;
    assert!(ok, "read_only token: {err}");
    let ro: Value = serde_json::from_str(&out).unwrap();
    let ro_token = ro["token"].as_str().unwrap();
    let (ok, _, err) = cli(
        &api_url,
        ro_token,
        &["jwt", "forge-replay", source_id, "--alg", "none"],
    )
    .await;
    assert!(!ok && err.contains("403"), "{err}");
    assert_eq!(seen.lock().unwrap().len(), 4);

    let (ok, out, err) = cli(&api_url, root, &["actions", "--limit", "20"]).await;
    assert!(ok, "actions: {err}");
    assert!(
        out.contains("replay.jwt_forge") && out.contains(source_id) && out.contains("jwt-fixture")
    );
    assert!(!out.contains(&seed) && !out.contains("PRIVATE KEY"));
    std::fs::remove_dir_all(tmp).unwrap();
    node.shutdown();
    server.abort();
}
