//! Transport regressions for the HTTP/1 MITM proxy path, written while attributing two
//! field observations (short directory-listing bodies and a stall after a slow request).
//! Every origin here is a synthetic loopback server scripted byte-for-byte; each case
//! compares what a raw client receives through the proxy with what it receives directly
//! from the same origin, and with the exchange stored in History.

use spidertron_core::routing::RoutingConfig;
use spidertron_proxy::ca::ensure_crypto_provider;
use spidertron_proxy::transport::save_project_routing_config;
use spidertron_proxy::wire::{read_raw_http_request, read_raw_http_response};
use spidertron_proxy::{
    CertificateAuthority, InterceptController, NodeEvent, ProxyContext, ProxyServer,
    WsActiveRegistry,
};
use spidertron_store::{ExchangeDetail, ExchangeFilter, ProjectStore, SqliteStore};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

const DEADLINE: Duration = Duration::from_secs(30);

fn setup_ctx() -> (Arc<SqliteStore>, Arc<ProxyContext>, String) {
    ensure_crypto_provider();
    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let proj = store.create_project("transport", "loopback transport regressions", "dean").unwrap();
    let ca = Arc::new(CertificateAuthority::load_or_create(store.as_ref()).unwrap());
    let (events, _) = broadcast::channel::<NodeEvent>(256);
    let intercept = Arc::new(InterceptController::new(events.clone()));
    let ctx = Arc::new(ProxyContext {
        store: store.clone(),
        ca,
        intercept,
        events,
        ws_registry: Arc::new(WsActiveRegistry::default()),
        active_project_id: RwLock::new(proj.id.clone()),
        active_task_id: RwLock::new(None),
        default_actor_name: RwLock::new("transport-test".into()),
        upstream_proxy: RwLock::new(None),
        wire_limits: RwLock::new(spidertron_proxy::WireReadLimits::default()),
        credential_resolver: RwLock::new(None),
    });
    (store, ctx, proj.id)
}

/// What a scripted origin writes for one request.
#[derive(Clone)]
struct Script {
    /// Exact bytes written to the socket.
    bytes: Vec<u8>,
    /// Write in pieces of this many bytes (0 = one write).
    piece: usize,
    /// Pause between pieces.
    gap_ms: u64,
    /// Pause before the first byte.
    delay_ms: u64,
    after: After,
}

#[derive(Clone, Copy)]
enum After {
    /// Close the connection after writing.
    Close,
    /// Keep the socket open without writing, then close (a keep-alive timeout analogue).
    HoldThenClose(u64),
    /// Serve the next request on the same connection.
    KeepAlive,
}

impl Script {
    fn close(bytes: Vec<u8>) -> Self {
        Script { bytes, piece: 0, gap_ms: 0, delay_ms: 0, after: After::Close }
    }
}

type Handler = Arc<dyn Fn(&str) -> Script + Send + Sync>;

/// Spawn an origin that answers each request with `handler(path)` and records every raw
/// request it receives.
async fn spawn_origin(handler: Handler) -> (u16, Arc<Mutex<Vec<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            let handler = handler.clone();
            let seen = seen_c.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                loop {
                    let Ok(Some(req)) = read_raw_http_request(&mut sock, &mut buf).await else {
                        return;
                    };
                    let path = String::from_utf8_lossy(&req)
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    seen.lock().unwrap().push(req);
                    let script = handler(&path);
                    if script.delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(script.delay_ms)).await;
                    }
                    let piece = if script.piece == 0 { script.bytes.len().max(1) } else { script.piece };
                    for (i, part) in script.bytes.chunks(piece).enumerate() {
                        if i > 0 && script.gap_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(script.gap_ms)).await;
                        }
                        if sock.write_all(part).await.is_err() {
                            return;
                        }
                        let _ = sock.flush().await;
                    }
                    match script.after {
                        After::Close => return,
                        After::HoldThenClose(ms) => {
                            tokio::time::sleep(Duration::from_millis(ms)).await;
                            return;
                        }
                        After::KeepAlive => continue,
                    }
                }
            });
        }
    });
    (port, seen)
}

fn proxied_get(port: u16, path: &str) -> Vec<u8> {
    format!("GET http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: raw/1\r\nAccept: */*\r\nConnection: close\r\n\r\n").into_bytes()
}

fn direct_get(port: u16, path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: raw/1\r\nAccept: */*\r\nConnection: close\r\n\r\n").into_bytes()
}

/// Send one request and read until the peer closes.
async fn roundtrip_to_eof(addr: SocketAddr, req: &[u8]) -> Vec<u8> {
    tokio::time::timeout(DEADLINE, async {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req).await.unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        out
    })
    .await
    .expect("client read did not finish")
}

/// The stored exchange for `path`, waiting briefly for the record to land.
async fn stored(store: &SqliteStore, pid: &str, path: &str) -> ExchangeDetail {
    let start = Instant::now();
    loop {
        let list = store
            .list_exchanges(pid, &ExchangeFilter { path_prefix: Some(path.to_string()), ..Default::default() })
            .unwrap();
        if let Some(s) = list.iter().find(|s| s.path == path) {
            return store.get_exchange(pid, &s.id).unwrap().unwrap();
        }
        assert!(start.elapsed() < DEADLINE, "no stored exchange for {path}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn body_of(resp: &[u8]) -> &[u8] {
    let at = resp.windows(4).position(|w| w == b"\r\n\r\n").expect("header end") + 4;
    &resp[at..]
}

fn cl_response(content_type: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n{extra}Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// A serve-index style listing: icons inlined as data URIs, absolute `a href` values, UTF-8.
fn listing_html(dir: &str, files: usize, absolute: bool) -> String {
    let mut items = String::new();
    for i in 0..files {
        let name = format!("file-{i:02}-caf\u{e9}.md");
        let href = if absolute { format!("{dir}{name}") } else { name.clone() };
        items.push_str(&format!(
            "<li><a href=\"{href}\" class=\"icon icon-file\" title=\"{name}\"><span class=\"name\">{name}</span><span class=\"size\">{}</span></a></li>\n",
            1000 + i
        ));
    }
    let icon = format!(".icon-file{{background-image:url(data:image/png;base64,{})}}\n", "iVBORw0KGgo".repeat(40));
    format!(
        "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>listing directory {dir}</title><style>{}</style></head>\n<body class=\"directory\"><ul id=\"files\">\n{items}</ul></body></html>",
        icon.repeat(8)
    )
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

/// Bodies of many shapes and sizes reach the client exactly as the origin wrote them, identical
/// to a direct fetch and to the stored response, with no response-side transformation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxied_responses_match_origin_bytes_across_framings_sizes_and_split_writes() {
    let (store, ctx, pid) = setup_ctx();
    let proxy = ProxyServer::start("127.0.0.1:0", ctx).await.unwrap();

    let mut cases: Vec<(String, Script)> = Vec::new();
    // Buffer-boundary sizes for the proxy's 4 KiB/8 KiB reads, including the field sizes.
    for size in [1usize, 4095, 4096, 4097, 8191, 8192, 8193, 8927, 11344, 16383, 16384, 16385, 65537] {
        let body: Vec<u8> = (0..size).map(|i| b"abcdefghij<>/\r\n"[i % 15]).collect();
        cases.push((format!("/size-{size}"), Script::close(cl_response("text/plain", "", &body))));
    }
    let listing = listing_html("/files/", 24, true);
    cases.push((
        "/listing".into(),
        Script::close(cl_response("text/html; charset=utf-8", "X-Content-Type-Options: nosniff\r\nETag: W/\"2c50-abc\"\r\n", listing.as_bytes())),
    ));
    let multibyte = "caf\u{e9} \u{65e5}\u{672c} \u{1f577}\u{fe0f} </html>".repeat(300);
    cases.push(("/multibyte".into(), Script::close(cl_response("text/html; charset=utf-8", "", multibyte.as_bytes()))));
    let mut invalid = b"<html>".to_vec();
    invalid.extend_from_slice(&[0xff, 0xfe, 0x00, 0x80, 0xc3, 0x28, b'\n', b'\r']);
    invalid.extend_from_slice(&[0xe9; 5000]);
    invalid.extend_from_slice(b"</html>");
    cases.push(("/invalid-utf8".into(), Script::close(cl_response("text/html; charset=utf-8", "", &invalid))));
    let line_endings = b"line one\nline two\r\nline three\rline four\n\n".repeat(200);
    cases.push(("/line-endings".into(), Script::close(cl_response("text/plain", "", &line_endings))));
    let gz = gzip(listing.as_bytes());
    cases.push((
        "/gzip".into(),
        Script::close(cl_response("text/html; charset=utf-8", "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n", &gz)),
    ));
    let mut chunked = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nTransfer-Encoding: chunked\r\nTrailer: X-Digest\r\n\r\n".to_vec();
    for part in listing.as_bytes().chunks(4093) {
        chunked.extend_from_slice(format!("{:x};ext=1\r\n", part.len()).as_bytes());
        chunked.extend_from_slice(part);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\nX-Digest: sha-256=synthetic\r\n\r\n");
    cases.push(("/chunked".into(), Script::close(chunked)));
    let mut close_delimited = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n".to_vec();
    close_delimited.extend_from_slice(listing.as_bytes());
    cases.push(("/close-delimited".into(), Script::close(close_delimited)));
    // Header split mid-line, then the body trickles in 1000-byte pieces.
    cases.push((
        "/split".into(),
        Script {
            bytes: cl_response("text/html; charset=utf-8", "", listing.as_bytes()),
            piece: 1000,
            gap_ms: 5,
            delay_ms: 0,
            after: After::Close,
        },
    ));
    cases.push((
        "/tiny-pieces".into(),
        Script {
            bytes: cl_response("text/plain", "X-Odd:  spaced \t\r\n", b"0123456789".repeat(50).as_slice()),
            piece: 7,
            gap_ms: 1,
            delay_ms: 0,
            after: After::Close,
        },
    ));

    let table: Arc<Vec<(String, Script)>> = Arc::new(cases);
    let lookup = table.clone();
    let (port, _seen) = spawn_origin(Arc::new(move |path: &str| {
        lookup.iter().find(|(p, _)| p == path).map(|(_, s)| s.clone()).unwrap()
    }))
    .await;
    let origin: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    for (path, script) in table.iter() {
        let direct = roundtrip_to_eof(origin, &direct_get(port, path)).await;
        let proxied = roundtrip_to_eof(proxy.local_addr(), &proxied_get(port, path)).await;
        assert_eq!(direct, script.bytes, "{path}: direct fetch differs from script");
        assert_eq!(proxied, direct, "{path}: proxied bytes differ from direct bytes");
        let ex = stored(&store, &pid, path).await;
        assert_eq!(ex.resp_raw, direct, "{path}: stored response differs from wire bytes");
        assert!(ex.resp_original_raw.is_empty(), "{path}: unexpected response transformation");
        assert_eq!(ex.summary.attempt_state, "completed", "{path}: {}", ex.summary.error_text);
        assert!(ex.summary.error_text.is_empty(), "{path}: {}", ex.summary.error_text);
        assert!(!ex.summary.modified, "{path}");
        assert!(
            !ex.summary.transforms.iter().any(|t| t.starts_with("rewrite.response") || t.contains("content_length")),
            "{path}: {:?}",
            ex.summary.transforms
        );
    }
    proxy.shutdown();
}

/// The request reaches the origin with only the documented hop changes: Accept-Encoding is
/// neither added nor removed, so the origin's compression choice is the client's.
#[tokio::test]
async fn proxy_forwards_accept_encoding_exactly_as_the_client_sent_it() {
    let (_store, ctx, _pid) = setup_ctx();
    let proxy = ProxyServer::start("127.0.0.1:0", ctx).await.unwrap();
    let (port, seen) = spawn_origin(Arc::new(|_: &str| Script::close(cl_response("text/plain", "", b"ok")))).await;

    let without = proxied_get(port, "/none");
    let identity = format!("GET http://127.0.0.1:{port}/identity HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept-Encoding: identity\r\nProxy-Connection: Keep-Alive\r\nConnection: close\r\n\r\n").into_bytes();
    roundtrip_to_eof(proxy.local_addr(), &without).await;
    roundtrip_to_eof(proxy.local_addr(), &identity).await;

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0], direct_get(port, "/none"), "origin-form rewrite must be the only change");
    assert_eq!(
        seen[1],
        format!("GET /identity HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n").into_bytes()
    );
    proxy.shutdown();
}

/// On one keep-alive client connection, GET, HEAD (Content-Length but no body), 304 and GET
/// again are framed and delivered exactly; HEAD and 304 do not swallow the next response.
#[tokio::test]
async fn keep_alive_client_connection_frames_head_and_304_without_desync() {
    let (store, ctx, pid) = setup_ctx();
    let proxy = ProxyServer::start("127.0.0.1:0", ctx).await.unwrap();
    let listing = listing_html("/files/", 20, true);
    let full = cl_response("text/html; charset=utf-8", "Connection: keep-alive\r\n", listing.as_bytes());
    let head = full[..full.len() - listing.len()].to_vec();
    let not_modified = b"HTTP/1.1 304 Not Modified\r\nETag: W/\"1\"\r\nContent-Length: 11344\r\n\r\n".to_vec();
    let (f, h, n) = (full.clone(), head.clone(), not_modified.clone());
    let (port, _) = spawn_origin(Arc::new(move |path: &str| {
        let bytes = match path {
            "/head" => h.clone(),
            "/cached" => n.clone(),
            _ => f.clone(),
        };
        Script { after: After::KeepAlive, ..Script::close(bytes) }
    }))
    .await;

    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let mut leftover = Vec::new();
    for (method, path, expected) in [
        ("GET", "/first", &full),
        ("HEAD", "/head", &head),
        ("GET", "/cached", &not_modified),
        ("GET", "/second", &full),
    ] {
        let req = format!("{method} http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        client.write_all(req.as_bytes()).await.unwrap();
        let resp = tokio::time::timeout(DEADLINE, read_raw_http_response(&mut client, &mut leftover, method))
            .await
            .expect("response")
            .unwrap();
        assert_eq!(&resp, expected, "{method} {path}");
        let ex = stored(&store, &pid, path).await;
        assert_eq!(&ex.resp_raw, expected, "{method} {path} stored");
        assert_eq!(ex.summary.attempt_state, "completed", "{method} {path}");
    }
    assert!(leftover.is_empty(), "no stray bytes after the last response");
    proxy.shutdown();
}

/// The field mechanism: an origin computes Content-Length from a rendered listing, a later
/// response wrapper shortens the hrefs, and the socket is held open (keep-alive) until the
/// origin closes it. The proxy delivers exactly the origin's short body, closes like the
/// origin, and History records the shortfall as an incomplete attempt.
#[tokio::test]
async fn origin_declared_content_length_longer_than_body_is_mirrored_and_flagged() {
    let (store, ctx, pid) = setup_ctx();
    let proxy = ProxyServer::start("127.0.0.1:0", ctx).await.unwrap();
    let rendered = listing_html("/files/", 12, true);
    let sent_body = listing_html("/files/", 12, false);
    assert!(sent_body.len() < rendered.len());
    let mut wire = format!(
        "HTTP/1.1 200 OK\r\nX-Content-Type-Options: nosniff\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\n",
        rendered.len()
    )
    .into_bytes();
    wire.extend_from_slice(sent_body.as_bytes());
    let script = Script { after: After::HoldThenClose(400), ..Script::close(wire.clone()) };
    let s = script.clone();
    let (port, _) = spawn_origin(Arc::new(move |_: &str| s.clone())).await;
    let origin: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let direct = roundtrip_to_eof(origin, &direct_get(port, "/files/")).await;
    let proxied = roundtrip_to_eof(proxy.local_addr(), &proxied_get(port, "/files/")).await;
    assert_eq!(direct, wire);
    assert_eq!(proxied, direct, "proxy must mirror the origin's short body byte for byte");
    assert!(body_of(&proxied).ends_with(b"</html>"));
    let shortfall = rendered.len() - sent_body.len();

    let ex = stored(&store, &pid, "/files/").await;
    assert_eq!(ex.resp_raw, wire);
    assert!(ex.resp_original_raw.is_empty());
    assert_eq!(ex.summary.status_code, Some(200));
    assert_eq!(ex.summary.attempt_state, "incomplete");
    assert_eq!(ex.summary.failure_stage, "eof");
    assert_eq!(
        ex.summary.error_text,
        format!("premature EOF: received {} of {} expected bytes", sent_body.len(), rendered.len())
    );
    assert!(shortfall > 0);
    proxy.shutdown();
}

/// A slow origin request does not delay other proxied requests, whether they go to the same
/// origin or another one, on new connections or on a reused keep-alive client connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_origin_request_does_not_block_other_proxied_requests() {
    let (store, ctx, pid) = setup_ctx();
    let proxy = ProxyServer::start("127.0.0.1:0", ctx).await.unwrap();
    let (slow_port, _) = spawn_origin(Arc::new(|path: &str| {
        let mut s = Script::close(cl_response("text/plain", "", path.as_bytes()));
        if path == "/slow" {
            s.delay_ms = 6_000;
        }
        s
    }))
    .await;
    let (other_port, _) = spawn_origin(Arc::new(|path: &str| {
        Script { after: After::KeepAlive, ..Script::close(cl_response("text/plain", "", path.as_bytes())) }
    }))
    .await;

    let proxy_addr = proxy.local_addr();
    let slow = tokio::spawn(async move { roundtrip_to_eof(proxy_addr, &proxied_get(slow_port, "/slow")).await });
    // Let the slow request reach the origin before the others start.
    tokio::time::sleep(Duration::from_millis(200)).await;

    for i in 0..3 {
        let same = roundtrip_to_eof(proxy_addr, &proxied_get(slow_port, &format!("/same-{i}"))).await;
        assert!(body_of(&same) == format!("/same-{i}").as_bytes());
        let other = roundtrip_to_eof(proxy_addr, &proxied_get(other_port, &format!("/other-{i}"))).await;
        assert!(body_of(&other) == format!("/other-{i}").as_bytes());
    }
    let mut reused = TcpStream::connect(proxy_addr).await.unwrap();
    let mut leftover = Vec::new();
    for i in 0..3 {
        let req = format!("GET http://127.0.0.1:{other_port}/reused-{i} HTTP/1.1\r\nHost: 127.0.0.1:{other_port}\r\n\r\n");
        reused.write_all(req.as_bytes()).await.unwrap();
        let resp = read_raw_http_response(&mut reused, &mut leftover, "GET").await.unwrap();
        assert!(body_of(&resp) == format!("/reused-{i}").as_bytes());
    }
    assert!(!slow.is_finished(), "nine other requests completed while the slow one is outstanding");

    let slow_resp = slow.await.unwrap();
    assert_eq!(body_of(&slow_resp), b"/slow");
    assert_eq!(stored(&store, &pid, "/slow").await.summary.attempt_state, "completed");
    proxy.shutdown();
}

/// A client that gives up on a slow request does not stall later traffic, and History says
/// the response was produced after the client had closed instead of claiming a clean delivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn abandoned_slow_request_is_recorded_as_client_disconnect_and_does_not_stall() {
    let (store, ctx, pid) = setup_ctx();
    let proxy = ProxyServer::start("127.0.0.1:0", ctx).await.unwrap();
    let (port, _) = spawn_origin(Arc::new(|path: &str| {
        let mut s = Script::close(cl_response("text/plain", "", path.as_bytes()));
        if path == "/abandoned" {
            s.delay_ms = 1_500;
        }
        s
    }))
    .await;

    let mut gone = TcpStream::connect(proxy.local_addr()).await.unwrap();
    gone.write_all(&proxied_get(port, "/abandoned")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(gone);

    let after = roundtrip_to_eof(proxy.local_addr(), &proxied_get(port, "/after")).await;
    assert_eq!(body_of(&after), b"/after");

    let ex = stored(&store, &pid, "/abandoned").await;
    assert_eq!(ex.summary.status_code, Some(200));
    assert_eq!(ex.resp_raw, cl_response("text/plain", "", b"/abandoned"), "origin evidence kept");
    assert_eq!(ex.summary.attempt_state, "incomplete", "{}", ex.summary.error_text);
    assert!(
        ex.summary.failure_stage == "client_disconnect" || ex.summary.failure_stage == "client_write",
        "{}: {}",
        ex.summary.failure_stage,
        ex.summary.error_text
    );
    // A client that keeps its connection open is still recorded as a clean delivery.
    assert_eq!(stored(&store, &pid, "/after").await.summary.attempt_state, "completed");
    proxy.shutdown();
}

/// The project's routing `io_timeout_ms` bounds upstream inactivity on the HTTP/1 proxy path:
/// a silent origin yields a labelled 504, a stall after the response head is mirrored as sent
/// and closed, and a slow but steady transfer longer than the timeout still completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_idle_timeout_reports_silence_and_mirrors_partial_responses() {
    let (store, ctx, pid) = setup_ctx();
    let cfg = RoutingConfig { io_timeout_ms: 400, ..RoutingConfig::default() };
    save_project_routing_config(store.as_ref(), &pid, &cfg).unwrap();
    let proxy = ProxyServer::start("127.0.0.1:0", ctx).await.unwrap();

    let partial = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\nfirst-forty-bytes-of-a-hundred-byte-body".to_vec();
    let steady = cl_response("text/plain", "", &b"x".repeat(1600));
    let (p, s) = (partial.clone(), steady.clone());
    let (port, _) = spawn_origin(Arc::new(move |path: &str| match path {
        "/silent" => Script { after: After::HoldThenClose(15_000), ..Script::close(Vec::new()) },
        "/stall" => Script { after: After::HoldThenClose(15_000), ..Script::close(p.clone()) },
        // 1,600 bytes in 100-byte pieces every 150 ms: about 2.3 s total, never idle 400 ms.
        _ => Script { piece: 100, gap_ms: 150, ..Script::close(s.clone()) },
    }))
    .await;

    let t = Instant::now();
    let silent = roundtrip_to_eof(proxy.local_addr(), &proxied_get(port, "/silent")).await;
    assert!(t.elapsed() < Duration::from_secs(10), "answered well before the origin's 15 s hold");
    assert!(silent.starts_with(b"HTTP/1.1 504 Gateway Timeout\r\n"), "{}", String::from_utf8_lossy(&silent));
    let ex = stored(&store, &pid, "/silent").await;
    assert_eq!(ex.summary.attempt_state, "failed");
    assert_eq!(ex.summary.failure_stage, "timeout");
    assert!(ex.resp_raw.is_empty(), "no origin bytes were received");
    assert!(ex.summary.error_text.contains("idle timeout"), "{}", ex.summary.error_text);

    let t = Instant::now();
    let stalled = roundtrip_to_eof(proxy.local_addr(), &proxied_get(port, "/stall")).await;
    assert!(t.elapsed() < Duration::from_secs(10));
    assert_eq!(stalled, partial, "the received head and partial body are mirrored unchanged");
    let ex = stored(&store, &pid, "/stall").await;
    assert_eq!(ex.resp_raw, partial);
    assert_eq!(ex.summary.attempt_state, "incomplete");
    assert_eq!(ex.summary.failure_stage, "timeout");

    let steady_resp = roundtrip_to_eof(proxy.local_addr(), &proxied_get(port, "/steady")).await;
    assert_eq!(steady_resp, steady);
    let ex = stored(&store, &pid, "/steady").await;
    assert_eq!(ex.summary.attempt_state, "completed", "{}", ex.summary.error_text);
    assert!(ex.summary.duration_ms > 400, "the transfer outlasted the idle timeout");
    proxy.shutdown();
}
