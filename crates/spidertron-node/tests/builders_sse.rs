//! Upload payload builders (C4) and server-sent event inspection (C5), end to end.
//!
//! (a) A multipart upload is built through the Control API and through `spidertron build`,
//!     with a ZIP whose entry names climb out of their directory as one file part, then sent
//!     with Replay to a loopback fixture that records the exact bytes it received.
//! (b) A loopback fixture streams a chunked `text/event-stream` response; it is captured
//!     through the proxy and through Replay, and its events are read through the API and
//!     `spidertron sse`.
//!
//! The node runs in-process on random loopback ports with an in-memory store. The CLI is
//! located next to this test's target directory; `cargo test --workspace` builds it (for a
//! single-crate run build it first with `cargo build -p spidertron-cli`).

use base64::Engine;
use serde_json::{json, Value};
use spidertron_core::http::{decoded_body_view, find_header_end, parse_raw_response};
use spidertron_node::{NodeConfig, RunningNode};
use spidertron_proxy::wire::read_raw_http_response;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "builders-root-secret";

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn unb64(v: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(v.as_str().expect("base64 string")).unwrap()
}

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

/// Reads one request (head plus Content-Length body) and returns its exact bytes.
async fn read_request(socket: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if let Some((_, body_off, _)) = find_header_end(&buf) {
            let head = String::from_utf8_lossy(&buf[..body_off]).to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                .unwrap_or(0);
            while buf.len() < body_off + len {
                match socket.read(&mut chunk).await {
                    Ok(0) | Err(_) => return Some(buf),
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            return Some(buf);
        }
        match socket.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// The synthetic event stream, sent in several chunks: CRLF and LF endings, a comment, a
/// retry, a multi-line JSON data event, an id-only block, and a final event without its
/// blank line (which must be discarded).
const SSE_CHUNKS: &[&[u8]] = &[
    b"\xEF\xBB\xBF: stream opened\r\nretry: 1500\r\n\r\n",
    b"id: 1\r\nevent: token\r\ndata: {\"delta\":\"Hel\"}\r\n\r\n",
    b"id: 2\nevent: token\ndata: {\"delta\":\"lo\"}\n\n",
    b"event: tool_call\ndata: {\"name\":\"lookup\",\ndata:  \"args\":{}}\n\n",
    b"data: plain\n: trailing comment\n\nid: 9\n\n",
    b"event: done\ndata: never dispatched\n",
];

/// Serves `/upload` (records the exact request bytes) and `/events` (chunked event stream).
async fn fixture_server() -> (u16, Arc<Mutex<Vec<Vec<u8>>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&received);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break };
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let Some(req) = read_request(&mut socket).await else { return };
                log.lock().unwrap().push(req.clone());
                if req.starts_with(b"GET /events ") || req.starts_with(b"GET http://") && req.windows(8).any(|w| w == b"/events ") {
                    let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    if socket.write_all(head).await.is_err() {
                        return;
                    }
                    for c in SSE_CHUNKS {
                        let mut framed = format!("{:x}\r\n", c.len()).into_bytes();
                        framed.extend_from_slice(c);
                        framed.extend_from_slice(b"\r\n");
                        if socket.write_all(&framed).await.is_err() {
                            return;
                        }
                        let _ = socket.flush().await;
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    let _ = socket.write_all(b"0\r\n\r\n").await;
                } else {
                    let body = b"stored";
                    let resp = format!("HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.write_all(body).await;
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, received, task)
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
    project: String,
    nodes_dir: PathBuf,
}

impl Cli {
    async fn run(&self, args: &[&str]) -> (i32, Vec<u8>, String) {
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
            .args(["--api-url", &self.api_url, "--token", TOKEN, "--project", &self.project])
            .args(args);
        let out = command.output().await.expect("run spidertron");
        (out.status.code().unwrap_or(-1), out.stdout, String::from_utf8_lossy(&out.stderr).to_string())
    }

    async fn ok(&self, args: &[&str]) -> Vec<u8> {
        let (code, out, err) = self.run(args).await;
        assert_eq!(code, 0, "spidertron {args:?} failed: {err}");
        out
    }
}

/// Python's zipfile, an implementation independent of ours, reads the archive: names,
/// contents, the symlink mode and the chosen modification time. Skipped without python3.
fn python_zip_listing(path: &Path) -> Option<Value> {
    let script = [
        "import json,stat,sys,zipfile",
        "z=zipfile.ZipFile(sys.argv[1])",
        "bad=z.testzip()",
        "out=[{'name':i.filename,'data':z.read(i).decode('latin-1'),'symlink':stat.S_ISLNK(i.external_attr>>16),'date':list(i.date_time),'method':i.compress_type} for i in z.infolist()]",
        "print(json.dumps({'bad':bad,'entries':out}))",
    ]
    .join("\n");
    let out = std::process::Command::new("python3").arg("-I").arg("-c").arg(script).arg(path).output().ok()?;
    if !out.status.success() {
        panic!("python3 zipfile could not read the archive: {}", String::from_utf8_lossy(&out.stderr));
    }
    Some(serde_json::from_slice(&out.stdout).unwrap())
}

async fn start_node() -> (RunningNode, String) {
    let node = RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(TOKEN.into()),
        upstream_proxy: None,
        default_project_name: "builders".into(),
        no_auto_update: true,
        discovery: None,
    })
    .await
    .unwrap();
    let (_, st) = http_call(node.api_addr, "GET", "/api/status", TOKEN, None).await;
    let pid = json_of(&st)["active_project_id"].as_str().unwrap().to_string();
    (node, pid)
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("spidertron-{tag}-{}", spidertron_core::attribution::new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn built_archives_and_multipart_uploads_reach_the_target_byte_for_byte() {
    let (node, pid) = start_node().await;
    let (port, received, server) = fixture_server().await;
    let dir = scratch("builders");
    let cli = Cli { api_url: format!("http://{}", node.api_addr), project: pid.clone(), nodes_dir: dir.clone() };

    // --- A ZIP through the API: climbing and absolute names, a symlink, a chosen time ---
    let spec = json!({
        "format": "zip",
        "mtime": "2021-06-01T10:20:30Z",
        "entries": [
            { "name": "../../escape.txt", "data": "climbed", "method": "stored" },
            { "name": "/abs/abs.txt", "data": { "hex": "00ff41" } },
            { "name": "link", "kind": "symlink", "target": "/etc/hostname" },
        ]
    });
    let (code, body) = http_call(node.api_addr, "POST", "/api/tools/build/archive", TOKEN, Some(&spec.to_string())).await;
    assert_eq!(code, 200, "{body}");
    let built = json_of(&body);
    let api_zip = unb64(&built["data_base64"]);
    assert_eq!(built["length"], api_zip.len());
    assert_eq!(built["entries"][0]["unsafe_name"], "has a .. component");
    assert_eq!(built["entries"][2]["mode"], "120777");

    // The CLI builds the identical bytes from the same entries.
    let zip_path = dir.join("evil.zip");
    let zip_s = zip_path.to_string_lossy().to_string();
    cli.ok(&[
        "build", "zip", "--mtime", "2021-06-01T10:20:30Z",
        "--entry", "name=../../escape.txt,data=climbed,method=stored",
        "--entry", "name=/abs/abs.txt,data=hex:00ff41",
        "--entry", "name=link,kind=symlink,target=/etc/hostname",
        "--output-file", &zip_s,
    ])
    .await;
    assert_eq!(std::fs::read(&zip_path).unwrap(), api_zip, "API and CLI builds differ");

    // Our own artifact parser lists it, flags the names and verifies CRCs on extraction.
    let req = json!({ "data_base64": b64(&api_zip), "filename": "evil.zip", "extract_entry": "../../escape.txt" });
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/artifacts/inspect"), TOKEN, Some(&req.to_string())).await;
    assert_eq!(code, 200, "{body}");
    let r = json_of(&body);
    assert_eq!(r["detected"]["kind"], "zip");
    let names: Vec<&str> = r["archive"]["entries"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["../../escape.txt", "/abs/abs.txt", "link"]);
    assert_eq!(r["archive"]["entries"][2]["is_symlink"], true);
    assert_eq!(r["extracted"]["crc_ok"], true);
    assert_eq!(unb64(&r["extracted"]["data_base64"]), b"climbed");

    // An independent implementation reads it the same way.
    match python_zip_listing(&zip_path) {
        Some(listing) => {
            assert!(listing["bad"].is_null(), "python zipfile CRC check: {listing}");
            let e = listing["entries"].as_array().unwrap();
            assert_eq!(e[0]["name"], "../../escape.txt");
            assert_eq!(e[0]["data"], "climbed");
            assert_eq!(e[0]["method"], 0);
            assert_eq!(e[0]["date"], json!([2021, 6, 1, 10, 20, 30]));
            assert_eq!(e[1]["name"], "/abs/abs.txt");
            assert_eq!(e[1]["data"], "\u{0}\u{ff}A");
            assert_eq!(e[1]["method"], 8);
            assert_eq!(e[2]["symlink"], true);
            assert_eq!(e[2]["data"], "/etc/hostname");
        }
        None => eprintln!("python3 is not available; skipped the independent ZIP check"),
    }

    // --- A multipart upload through the API, wrapped in a raw request, sent with Replay ---
    let target = format!("http://127.0.0.1:{port}/upload?dir=a");
    let spec = json!({
        "boundary": "spidertron-test-boundary",
        "parts": [
            { "name": "note", "body": "hello" },
            { "name": "archive", "filename": "../../uploads/evil.zip", "content_type": "application/zip", "body": { "base64": b64(&api_zip) } },
            { "name": "odd", "filename": { "hex": "612e70687000" }, "body": { "hex": "00ff" } },
        ],
        "request": { "url": target, "headers": ["X-Test: 1"] }
    });
    let (code, body) = http_call(node.api_addr, "POST", "/api/tools/build/multipart", TOKEN, Some(&spec.to_string())).await;
    assert_eq!(code, 200, "{body}");
    let built = json_of(&body);
    assert_eq!(built["content_type"], "multipart/form-data; boundary=spidertron-test-boundary");
    let mp_body = unb64(&built["body_base64"]);
    let raw_request = unb64(&built["raw_request_base64"]);
    assert!(raw_request.ends_with(&mp_body));
    assert!(raw_request.starts_with(format!("POST /upload?dir=a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Test: 1\r\nContent-Type: multipart/form-data; boundary=spidertron-test-boundary\r\nContent-Length: {}\r\n\r\n", mp_body.len()).as_bytes()));
    let archive_part = &built["parts"][1];
    let off = archive_part["body_offset"].as_u64().unwrap() as usize;
    assert_eq!(&mp_body[off..off + api_zip.len()], &api_zip[..]);
    assert_eq!(built["parts"][2]["filename"]["hex"], "612e70687000");
    assert!(built["warnings"].as_array().unwrap().iter().any(|w| w.as_str().unwrap().contains("NUL")));
    let expected_odd = b"--spidertron-test-boundary\r\nContent-Disposition: form-data; name=\"odd\"; filename=\"a.php\x00\"\r\n\r\n\x00\xff\r\n--spidertron-test-boundary--\r\n".to_vec();
    assert!(mp_body.ends_with(&expected_odd), "tail of the body");

    let replay = json!({
        "target_host": built["request"]["host"], "target_port": built["request"]["port"], "use_tls": false,
        "raw_request_base64": b64(&raw_request), "auto_content_length": false
    });
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"), TOKEN, Some(&replay.to_string())).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(json_of(&body)["exchange"]["status_code"], 201);
    assert_eq!(received.lock().unwrap().last().unwrap(), &raw_request, "the target got different bytes");

    // --- The same upload through the CLI: build a raw request file, then replay it ---
    let req_path = dir.join("upload.http");
    let req_s = req_path.to_string_lossy().to_string();
    let zip_part = format!("name=archive,filename=../../uploads/evil.zip,type=application/zip,body=file:{zip_s}");
    let (code, _, summary) = cli
        .run(&[
            "build", "multipart", "--boundary", "spidertron-test-boundary",
            "--part", "name=note,body=hello",
            "--part", &zip_part,
            "--part", "name=odd,filename=hex:612e70687000,body=hex:00ff",
            "--request-url", &target, "--header", "X-Test: 1",
            "--output-file", &req_s,
        ])
        .await;
    assert_eq!(code, 0, "{summary}");
    let cli_request = std::fs::read(&req_path).unwrap();
    assert_eq!(cli_request, raw_request, "API and CLI requests differ");
    let out = String::from_utf8(cli.ok(&["--json", "replay", "--host", "127.0.0.1", "--port", &port.to_string(), "--raw-file", &req_s, "--no-auto-cl"]).await).unwrap();
    assert!(out.contains("201"), "{out}");
    assert_eq!(received.lock().unwrap().last().unwrap(), &cli_request);

    // The bare body goes to standard output; --json describes the parts.
    let stdout_body = cli.ok(&["build", "multipart", "--boundary", "b", "--part", "name=a,body=1", "--line-ending", "lf", "--no-final-boundary"]).await;
    assert_eq!(stdout_body, b"--b\nContent-Disposition: form-data; name=\"a\"\n\n1");
    let described = json_of(&String::from_utf8(cli.ok(&["--json", "build", "multipart", "--boundary", "b", "--part", "name=a,body=1", "--duplicate-part", "1"]).await).unwrap());
    assert_eq!(described["parts"].as_array().unwrap().len(), 2);
    assert_eq!(described["variants"][0], "part 1 is written twice");
    assert_eq!(
        unb64(&described["data_base64"]),
        b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--\r\n"
    );

    // Validation errors and role access: read_only may build, nothing is sent.
    let (code, _) = http_call(node.api_addr, "POST", "/api/tools/build/multipart", TOKEN, Some(r#"{"parts":[{"body":"x"}]}"#)).await;
    assert_eq!(code, 400);
    let (code, _) = http_call(node.api_addr, "POST", "/api/tools/build/archive", TOKEN, Some(r#"{"entries":[{"name":"l","kind":"symlink"}]}"#)).await;
    assert_eq!(code, 400);
    let mint = json!({ "name": "ro", "principal": "auditor", "role": "read_only", "project_ids": [pid] }).to_string();
    let (code, minted) = http_call(node.api_addr, "POST", "/api/tokens", TOKEN, Some(&mint)).await;
    assert_eq!(code, 200, "{minted}");
    let ro = json_of(&minted)["token"].as_str().unwrap().to_string();
    let (code, _) = http_call(node.api_addr, "POST", "/api/tools/build/archive", &ro, Some(r#"{"format":"tar","entries":[{"name":"a","data":"b"}]}"#)).await;
    assert_eq!(code, 200);
    let (code, _) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"), &ro, Some(&replay.to_string())).await;
    assert_eq!(code, 403);

    assert_eq!(received.lock().unwrap().len(), 2, "only the two replays reached the target");
    server.abort();
    node.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// The recorded exchange for `path`, waiting for the proxy to store it.
async fn exchange_for(addr: std::net::SocketAddr, pid: &str, path: &str, source: &str) -> String {
    for _ in 0..400 {
        let (_, rows) = http_call(addr, "GET", &format!("/api/projects/{pid}/exchanges?limit=500"), TOKEN, None).await;
        if let Some(row) = json_of(&rows).as_array().unwrap().iter().find(|r| r["path"] == path && r["source"] == source) {
            return row["id"].as_str().unwrap().to_string();
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("no {source} exchange recorded for {path}");
}

fn assert_events(r: &Value) {
    assert_eq!(r["is_event_stream"], true, "{r}");
    assert_eq!(r["bom"], true);
    let events = r["events"].as_array().unwrap();
    let summary: Vec<(String, String, String)> = events
        .iter()
        .map(|e| (e["event"].as_str().unwrap().to_string(), e["id"].as_str().unwrap().to_string(), e["data"].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(
        summary,
        [
            ("token".to_string(), "1".to_string(), "{\"delta\":\"Hel\"}".to_string()),
            ("token".into(), "2".into(), "{\"delta\":\"lo\"}".into()),
            ("tool_call".into(), "2".into(), "{\"name\":\"lookup\",\n \"args\":{}}".into()),
            ("message".into(), "2".into(), "plain".into()),
        ]
    );
    assert_eq!(events[2]["data_is_json"], true);
    assert_eq!(events[3]["data_is_json"], false);
    assert_eq!(events[3]["comments"], json!([" trailing comment"]));
    assert_eq!(r["comment_count"], 2);
    assert_eq!(r["empty_blocks"], 2, "the opening comment/retry block and the id-only block");
    assert_eq!(r["reconnection_time_ms"], 1500);
    assert_eq!(r["last_event_id"], "9");
    assert_eq!(r["event_types"], json!({ "message": 1, "token": 2, "tool_call": 1 }));
    assert_eq!(r["discarded_tail"]["had_data"], true);
    assert!(r["line_endings"]["crlf"].as_u64().unwrap() >= 7 && r["line_endings"]["lf"].as_u64().unwrap() >= 10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captured_event_streams_are_listed_through_the_api_and_the_cli() {
    let (node, pid) = start_node().await;
    let (port, _received, server) = fixture_server().await;
    let dir = scratch("sse");
    let cli = Cli { api_url: format!("http://{}", node.api_addr), project: pid.clone(), nodes_dir: dir.clone() };

    // Through the proxy (the live SSE pass-through path).
    let mut s = TcpStream::connect(node.proxy_addr).await.unwrap();
    let req = format!("GET http://127.0.0.1:{port}/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut client_saw = Vec::new();
    s.read_to_end(&mut client_saw).await.unwrap();
    assert!(client_saw.windows(9).any(|w| w == b"tool_call"), "the client received the stream");
    let proxied = exchange_for(node.api_addr, &pid, "/events", "proxy").await;

    // Through Replay.
    let raw = format!("GET /events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n");
    let replay = json!({ "target_host": "127.0.0.1", "target_port": port, "use_tls": false, "raw_request_text": raw });
    let (code, body) = http_call(node.api_addr, "POST", &format!("/api/projects/{pid}/replay/oneshot"), TOKEN, Some(&replay.to_string())).await;
    assert_eq!(code, 200, "{body}");
    let replayed = json_of(&body)["exchange"]["id"].as_str().unwrap().to_string();

    for id in [&proxied, &replayed] {
        let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges/{id}/sse"), TOKEN, None).await;
        assert_eq!(code, 200, "{body}");
        let r = json_of(&body);
        assert_eq!(r["exchange_id"], id.as_str());
        assert_eq!(r["capture_truncated"], false);
        assert_events(&r);
        assert!(r["warnings"].as_array().unwrap().iter().any(|w| w.as_str().unwrap().contains("ended inside an event")));
    }
    let (code, body) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges/{proxied}/sse?max_events=2"), TOKEN, None).await;
    assert_eq!(code, 200);
    let r = json_of(&body);
    assert_eq!(r["events"].as_array().unwrap().len(), 2);
    assert_eq!(r["truncated"], true);
    let (code, _) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges/no-such/sse"), TOKEN, None).await;
    assert_eq!(code, 404);

    // CLI: JSON, the readable listing, and data only (for diffing two attempts).
    let out = cli.ok(&["--json", "sse", &proxied]).await;
    assert_events(&json_of(&String::from_utf8(out).unwrap()));
    let text = String::from_utf8(cli.ok(&["sse", &replayed]).await).unwrap();
    assert!(text.contains("#2 tool_call id=\"2\" (json)"), "{text}");
    assert!(text.contains("  : trailing comment"), "{text}");
    assert!(text.contains("Last-Event-ID on reconnect: \"9\""), "{text}");
    let data = String::from_utf8(cli.ok(&["sse", &proxied, "--data-only"]).await).unwrap();
    assert_eq!(data, "{\"delta\":\"Hel\"}\n{\"delta\":\"lo\"}\n{\"name\":\"lookup\",\\n \"args\":{}}\nplain\n");

    // Offline, from a saved response file.
    let (code, detail) = http_call(node.api_addr, "GET", &format!("/api/projects/{pid}/exchanges/{proxied}"), TOKEN, None).await;
    assert_eq!(code, 200);
    let resp_path = dir.join("resp.http");
    std::fs::write(&resp_path, unb64(&json_of(&detail)["resp_raw_base64"])).unwrap();
    let out = cli.ok(&["--json", "sse", "--input-file", &resp_path.to_string_lossy()]).await;
    assert_events(&json_of(&String::from_utf8(out).unwrap()));

    server.abort();
    node.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
