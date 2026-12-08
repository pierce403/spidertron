//! Offline artifact analysis through the Control API and the `spidertron artifact` CLI.
//!
//! A loopback fixture server returns a synthetic PNG (Exif GPS, a text chunk and an appended
//! ZIP, sent gzip-encoded) and a synthetic KeePass database. Both are captured through Replay
//! and then analysed from the recorded exchange, with no further target traffic.
//!
//! The node runs in-process on random loopback ports with an in-memory store, and the CLI is
//! pointed at it explicitly with a scratch `SPIDERTRON_NODES_DIR`. The CLI binary is located
//! next to this test's target directory; `cargo test --workspace` builds it (for a single-crate
//! run build it first with `cargo build -p spidertron-cli`).

use base64::Engine;
use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;
use serde_json::{json, Value};
use spidertron_core::http::{decoded_body_view, find_header_end, parse_raw_response};
use spidertron_node::{NodeConfig, RunningNode};
use spidertron_proxy::wire::read_raw_http_response;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const VAULT: &[u8] = include_bytes!("../../spidertron-core/tests/fixtures/artifact/synthetic-kdbx4-argon2.kdbx");
const VAULT_PASSWORD: &str = "fixture-password-not-secret";
const ENTRY_PASSWORD: &str = "fixture-entry-password";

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

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("not JSON ({e}): {text}"))
}

fn png_chunk(out: &mut Vec<u8>, ty: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(ty);
    out.extend_from_slice(data);
    let mut crc = flate2::Crc::new();
    crc.update(ty);
    crc.update(data);
    out.extend_from_slice(&crc.sum().to_be_bytes());
}

/// A little-endian TIFF block whose GPS directory places the image at 48.858167, 2.2945.
fn gps_tiff() -> Vec<u8> {
    let mut t = b"II\x2a\x00\x08\x00\x00\x00".to_vec();
    let entry = |t: &mut Vec<u8>, tag: u16, ty: u16, count: u32, value: [u8; 4]| {
        t.extend_from_slice(&tag.to_le_bytes());
        t.extend_from_slice(&ty.to_le_bytes());
        t.extend_from_slice(&count.to_le_bytes());
        t.extend_from_slice(&value);
    };
    // IFD0 at 8: one entry, the GPS pointer to 26.
    t.extend_from_slice(&1u16.to_le_bytes());
    entry(&mut t, 0x8825, 4, 1, 26u32.to_le_bytes());
    t.extend_from_slice(&0u32.to_le_bytes());
    // GPS IFD at 26: four entries, rationals at 80 and 104.
    t.extend_from_slice(&4u16.to_le_bytes());
    entry(&mut t, 0x0001, 2, 2, *b"N\0\0\0");
    entry(&mut t, 0x0002, 5, 3, 80u32.to_le_bytes());
    entry(&mut t, 0x0003, 2, 2, *b"E\0\0\0");
    entry(&mut t, 0x0004, 5, 3, 104u32.to_le_bytes());
    t.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(t.len(), 80);
    for (n, d) in [(48u32, 1u32), (51, 1), (2940, 100), (2, 1), (17, 1), (4020, 100)] {
        t.extend_from_slice(&n.to_le_bytes());
        t.extend_from_slice(&d.to_le_bytes());
    }
    t
}

/// A stored+deflated ZIP with a normal entry and one whose name climbs out of its directory.
fn small_zip() -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in [("note.txt", b"zip inside a png".as_slice()), ("../escape.txt", b"nope".as_slice())] {
        let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        let stored = e.finish().unwrap();
        let mut crc = flate2::Crc::new();
        crc.update(data);
        let offset = out.len() as u32;
        let mut common = Vec::new();
        for v in [20u16, 0, 8, 0, 0x5221] {
            common.extend_from_slice(&v.to_le_bytes());
        }
        common.extend_from_slice(&crc.sum().to_le_bytes());
        common.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        common.extend_from_slice(&(data.len() as u32).to_le_bytes());
        common.extend_from_slice(&(name.len() as u16).to_le_bytes());
        common.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&common);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&stored);
        central.extend_from_slice(b"PK\x01\x02\x14\x00");
        central.extend_from_slice(&common);
        central.extend_from_slice(&[0u8; 10]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0\x02\x00\x02\x00");
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn synthetic_png(appended: &[u8]) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&16u32.to_be_bytes());
    ihdr.extend_from_slice(&9u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    png_chunk(&mut out, b"IHDR", &ihdr);
    png_chunk(&mut out, b"tEXt", b"Description\0synthetic photo wall image");
    png_chunk(&mut out, b"eXIf", &gps_tiff());
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), Compression::default());
    z.write_all(&[0u8; 16 * 9 * 4 + 9]).unwrap();
    png_chunk(&mut out, b"IDAT", &z.finish().unwrap());
    png_chunk(&mut out, b"IEND", &[]);
    out.extend_from_slice(appended);
    out
}

/// Serves `/photo.png` (gzip content-coded) and `/vault.kdbx`, counting requests.
async fn fixture_server(photo: Vec<u8>) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&photo).unwrap();
    let photo_gz = Arc::new(gz.finish().unwrap());
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break };
            let counter = Arc::clone(&counter);
            let photo_gz = Arc::clone(&photo_gz);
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
                let head = String::from_utf8_lossy(&buf);
                let (ctype, encoding, body): (&str, &str, &[u8]) = if head.starts_with("GET /photo.png ") {
                    ("image/png", "Content-Encoding: gzip\r\n", &photo_gz)
                } else if head.starts_with("GET /vault.kdbx ") {
                    ("application/octet-stream", "", VAULT)
                } else {
                    ("text/plain", "", b"not found")
                };
                let mut resp = format!("HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n{encoding}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
                resp.extend_from_slice(body);
                let _ = socket.write_all(&resp).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, hits, task)
}

fn cli_binary() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let profile_dir = exe.parent().and_then(Path::parent).unwrap();
    let bin = profile_dir.join(format!("spidertron{}", std::env::consts::EXE_SUFFIX));
    assert!(bin.exists(), "{} is missing: run `cargo build -p spidertron-cli` first (cargo test --workspace builds it)", bin.display());
    bin
}

struct Cli {
    api_url: String,
    token: String,
    project: String,
    nodes_dir: PathBuf,
}

impl Cli {
    async fn run(&self, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
        let mut command = tokio::process::Command::new(cli_binary());
        command
            .env("SPIDERTRON_NODES_DIR", &self.nodes_dir)
            .env_remove("SPIDERTRON_API_URL")
            .env_remove("SPIDERTRON_TOKEN")
            .env_remove("SPIDERTRON_PROJECT")
            .env_remove("SPIDERTRON_ACTOR")
            .env_remove("SPIDERTRON_ACTOR_KIND")
            .env_remove("SPIDERTRON_TASK")
            .stdin(Stdio::null())
            .args(["--api-url", &self.api_url, "--token", &self.token, "--project", &self.project])
            .args(args);
        for (k, v) in env {
            command.env(k, v);
        }
        let out = command.output().await.expect("run spidertron");
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string())
    }
}

async fn replay_get(node: &RunningNode, token: &str, pid: &str, port: u16, path: &str) -> String {
    let raw = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n");
    let req = json!({ "target_host": "127.0.0.1", "target_port": port, "use_tls": false, "raw_request_text": raw });
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"), token, Some(&req.to_string())).await;
    assert_eq!(code, 200, "{body}");
    json_of(&body)["exchange"]["id"].as_str().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captured_image_and_vault_are_analysed_through_the_api_and_the_cli() {
    let token = "artifact-root-secret";
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(token.into()),
        upstream_proxy: None,
        default_project_name: "artifacts".into(),
        no_auto_update: true,
        discovery: None,
    })
    .await
    .unwrap();
    let (_, st) = http_call(node.api_addr, "GET", "/api/status", token, None).await;
    let pid = json_of(&st)["active_project_id"].as_str().unwrap().to_string();

    let zip = small_zip();
    let photo = synthetic_png(&zip);
    let (port, hits, server) = fixture_server(photo.clone()).await;
    let photo_id = replay_get(&node, token, &pid, port, "/photo.png").await;
    let vault_id = replay_get(&node, token, &pid, port, "/vault.kdbx").await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // --- API: the captured image, from its exchange (gzip content coding removed) ---
    let inspect = |body: Value| {
        let pid = pid.clone();
        let addr = node.api_addr;
        async move { http_call(addr, "POST", &format!("/api/projects/{pid}/artifacts/inspect"), token, Some(&body.to_string())).await }
    };
    let (code, body) = inspect(json!({ "exchange_id": photo_id, "extract_entry": "@trailing", "strings": { "min_len": 8 } })).await;
    assert_eq!(code, 200, "{body}");
    let r = json_of(&body);
    assert_eq!(r["source"], json!({ "kind": "exchange", "exchange_id": photo_id, "part": "response-body" }));
    assert_eq!(r["filename"], "photo.png");
    assert_eq!(r["declared_content_type"], "image/png");
    assert_eq!(r["detected"]["kind"], "png");
    assert_eq!(r["size"], photo.len());
    assert_eq!(r["image"]["width"], 16);
    assert_eq!(r["image"]["height"], 9);
    assert_eq!(r["image"]["text"][0]["value"], "synthetic photo wall image");
    let gps = &r["image"]["exif"][0]["gps"];
    assert_eq!(gps["latitude"], 48.858167);
    assert_eq!(gps["longitude"], 2.2945);
    assert_eq!(gps["coordinates"], "48.858167, 2.294500");
    assert_eq!(r["image"]["trailing_data"]["detected"]["kind"], "zip");
    assert_eq!(r["image"]["trailing_data"]["length"], zip.len());
    assert!(r["extractable"].as_array().unwrap().contains(&json!("@trailing")));
    assert!(r.get("preview_image").is_none(), "captured image bytes are returned only on explicit request");
    let (code, preview_body) = inspect(json!({ "exchange_id": photo_id, "preview_image": true })).await;
    assert_eq!(code, 200, "{preview_body}");
    let preview = json_of(&preview_body);
    assert_eq!(preview["preview_image"]["mime"], "image/png");
    let preview_bytes = base64::engine::general_purpose::STANDARD
        .decode(preview["preview_image"]["data_base64"].as_str().unwrap()).unwrap();
    assert_eq!(preview_bytes, photo, "preview uses the decoded captured body");
    assert_eq!(hits.load(Ordering::SeqCst), 2, "preview must not request the target again");
    let (_, non_image) = inspect(json!({ "exchange_id": vault_id, "preview_image": true })).await;
    assert!(json_of(&non_image).get("preview_image").is_none(), "vault bytes are never returned as an image");
    let (_, wrong_part) = inspect(json!({ "exchange_id": photo_id, "part": "request-body", "preview_image": true })).await;
    assert!(json_of(&wrong_part).get("preview_image").is_none());
    let extracted = base64::engine::general_purpose::STANDARD.decode(r["extracted"]["data_base64"].as_str().unwrap()).unwrap();
    assert_eq!(extracted, zip);
    assert!(r["strings"]["strings"].as_array().unwrap().iter().any(|s| s["text"].as_str().unwrap().contains("synthetic photo wall image")));

    // --- API: an uploaded vault, masked by default and revealed only on request ---
    let vault_b64 = base64::engine::general_purpose::STANDARD.encode(VAULT);
    let (code, body) = inspect(json!({ "data_base64": vault_b64, "filename": "vault.kdbx", "kdbx_password": VAULT_PASSWORD })).await;
    assert_eq!(code, 200, "{body}");
    let r = json_of(&body);
    assert_eq!(r["kdbx"]["unlocked"], true, "{body}");
    assert_eq!(r["kdbx"]["kdf"]["name"], "Argon2d");
    let entry = r["kdbx"]["database"]["entries"].as_array().unwrap().iter().find(|e| e["title"] == "Synthetic database").unwrap().clone();
    assert_eq!(entry["username"], "svc-fixture");
    assert_eq!(entry["password_present"], true);
    assert!(entry.get("password").is_none());
    assert!(!body.contains(ENTRY_PASSWORD) && !body.contains(VAULT_PASSWORD));
    let (_, revealed) = inspect(json!({ "exchange_id": vault_id, "kdbx_password": VAULT_PASSWORD, "reveal_secrets": true })).await;
    assert!(revealed.contains(ENTRY_PASSWORD), "{revealed}");
    let (_, wrong) = inspect(json!({ "exchange_id": vault_id, "kdbx_password": "wrong" })).await;
    assert!(json_of(&wrong)["kdbx"]["error"].as_str().unwrap().contains("wrong password"));

    // Request validation and the body limit (checked from Content-Length, before reading).
    let (code, _) = inspect(json!({})).await;
    assert_eq!(code, 400);
    let (code, _) = inspect(json!({ "data_base64": "AAAA", "exchange_id": photo_id })).await;
    assert_eq!(code, 400);
    let (code, _) = inspect(json!({ "data_base64": "not base64!!" })).await;
    assert_eq!(code, 400);
    let (code, _) = inspect(json!({ "exchange_id": "no-such-exchange" })).await;
    assert_eq!(code, 404);
    {
        let mut s = TcpStream::connect(node.api_addr).await.unwrap();
        let req = format!(
            "POST /api/projects/{pid}/artifacts/inspect HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 200000000\r\nConnection: close\r\n\r\n{{"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut leftover = Vec::new();
        let raw = read_raw_http_response(&mut s, &mut leftover, "POST").await.unwrap();
        assert_eq!(parse_raw_response(&raw).unwrap().status_code, 413);
    }

    // A read-only credential for this project may inspect; another project's may not.
    let (_, other) = http_call(node.api_addr, "POST", "/api/projects", token, Some(r#"{"name":"other"}"#)).await;
    let other_pid = json_of(&other)["id"].as_str().unwrap().to_string();
    let mint = |project: String| {
        let addr = node.api_addr;
        async move {
            let body = json!({ "name": "ro", "principal": "auditor", "role": "read_only", "project_ids": [project] }).to_string();
            let (code, body) = http_call(addr, "POST", "/api/tokens", token, Some(&body)).await;
            assert_eq!(code, 200, "{body}");
            json_of(&body)["token"].as_str().unwrap().to_string()
        }
    };
    let ro = mint(pid.clone()).await;
    let req = json!({ "exchange_id": photo_id, "preview_image": true }).to_string();
    let (code, read_only_preview) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/artifacts/inspect"), &ro, Some(&req)).await;
    assert_eq!(code, 200);
    assert_eq!(json_of(&read_only_preview)["preview_image"]["mime"], "image/png");
    let ro_other = mint(other_pid).await;
    let (code, _) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/artifacts/inspect"), &ro_other, Some(&req)).await;
    assert_eq!(code, 403);

    // The ledger records each analysis without any password or revealed value.
    let (_, actions) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/actions"), token, None).await;
    assert!(actions.contains("artifact.inspect"));
    assert!(!actions.contains(VAULT_PASSWORD) && !actions.contains(ENTRY_PASSWORD));

    // --- CLI, reading the same captured exchanges ---
    let nodes_dir = std::env::temp_dir().join(format!("spidertron-artifacts-{}", spidertron_core::attribution::new_id()));
    std::fs::create_dir_all(&nodes_dir).unwrap();
    let cli = Cli { api_url: format!("http://{}", node.api_addr), token: token.into(), project: pid.clone(), nodes_dir: nodes_dir.clone() };
    let (code, out, err) = cli.run(&["--json", "artifact", "inspect", "--input-exchange", &photo_id], &[]).await;
    assert_eq!(code, 0, "{err}");
    let r = json_of(&out);
    assert_eq!(r["source"]["exchange_id"], photo_id);
    assert_eq!(r["image"]["exif"][0]["gps"]["coordinates"], "48.858167, 2.294500");
    let (code, out, _) = cli.run(&["artifact", "inspect", "--input-exchange", &photo_id], &[]).await;
    assert_eq!(code, 0);
    assert!(out.contains("GPS: 48.858167, 2.294500") && out.contains("--entry @trailing"), "{out}");

    let (code, out, err) = cli.run(&["--json", "artifact", "inspect", "--input-exchange", &vault_id, "--kdbx-password", "env:SPIDERTRON_TEST_VAULT_PW"], &[("SPIDERTRON_TEST_VAULT_PW", VAULT_PASSWORD)]).await;
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains("visible in the process list"), "an env: spec does not warn");
    assert_eq!(json_of(&out)["kdbx"]["unlocked"], true);
    assert!(!out.contains(ENTRY_PASSWORD));
    let (code, out, _) = cli.run(&["artifact", "inspect", "--input-exchange", &vault_id, "--kdbx-password", "env:SPIDERTRON_TEST_VAULT_PW", "--reveal-secrets"], &[("SPIDERTRON_TEST_VAULT_PW", VAULT_PASSWORD)]).await;
    assert_eq!(code, 0);
    assert!(out.contains(&format!("password: {ENTRY_PASSWORD}")), "{out}");
    let (code, _, err) = cli.run(&["artifact", "inspect", "--input-exchange", &vault_id, "--kdbx-password", "a-literal-guess"], &[]).await;
    assert_eq!(code, 1, "a failed unlock exits non-zero");
    assert!(err.contains("visible in the process list"));

    // Extraction writes only where told, and refuses a climbing entry name as a path.
    let out_dir = nodes_dir.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let tail = out_dir.join("tail.zip");
    let tail_s = tail.to_string_lossy().to_string();
    let (code, _, err) = cli.run(&["artifact", "extract", "--input-exchange", &photo_id, "--entry", "@trailing", "--output", &tail_s], &[]).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::read(&tail).unwrap(), zip);
    let (code, _, err) = cli.run(&["artifact", "extract", "--input-exchange", &photo_id, "--entry", "@trailing", "--output", &tail_s], &[]).await;
    assert_ne!(code, 0);
    assert!(err.contains("already exists"), "{err}");
    let dir_s = out_dir.to_string_lossy().to_string();
    let (code, out, err) = cli.run(&["--json", "artifact", "extract", "--input-file", &tail_s, "--entry", "note.txt", "--output-dir", &dir_s], &[]).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(json_of(&out)["crc_ok"], true);
    assert_eq!(std::fs::read(out_dir.join("note.txt")).unwrap(), b"zip inside a png");
    let (code, _, err) = cli.run(&["artifact", "extract", "--input-file", &tail_s, "--entry", "../escape.txt", "--output-dir", &dir_s], &[]).await;
    assert_ne!(code, 0);
    assert!(err.contains("refusing"), "{err}");
    assert!(!nodes_dir.join("escape.txt").exists());

    let (code, out, _) = cli.run(&["artifact", "strings", "--input-file", &tail_s, "--min-len", "6"], &[]).await;
    assert_eq!(code, 0);
    assert!(out.contains("note.txt"), "{out}");

    // No analysis sent anything to the target.
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    server.abort();
    node.shutdown();
    let _ = std::fs::remove_dir_all(&nodes_dir);
}
