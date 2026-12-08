use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, ActorKind, TrafficSource};
use spidertron_core::fuzzer::AttackMode;
use spidertron_core::scope::{ScopeRule, ScopeRuleType};
use spidertron_core::ws::WsFrame;
use spidertron_proxy::ca::ensure_crypto_provider;
use spidertron_proxy::wire::{read_raw_http_request, read_raw_http_response};
use spidertron_proxy::{
    run_active_scan, run_passive_checks, send_raw_request, ActiveScanRequest, CheckCoverageStatus, AutomateRunner, CertificateAuthority,
    InterceptController, NodeEvent, ProxyContext, ProxyServer, ReplayRequestParams,
    StartFuzzRequest, WsActiveRegistry, ACTIVE_CHECK_REGISTRY_VERSION,
};
use spidertron_store::{ExchangeFilter, ProjectStore, SqliteStore, TaskRecord};
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio_rustls::{TlsAcceptor, TlsConnector};

async fn spawn_echo_http_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(req)) = read_raw_http_request(&mut sock, &mut buf).await else {
                    return;
                };
                let req_str = String::from_utf8_lossy(&req).to_string();

                // WebSocket upgrade echo endpoint
                if req_str.contains("Upgrade: websocket") {
                    let resp = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy==\r\n\r\n";
                    let _ = sock.write_all(resp).await;
                    let mut ws_buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                ws_buf.extend_from_slice(&tmp[..n]);
                                if let Ok((frame, consumed)) = WsFrame::decode(&ws_buf) {
                                    ws_buf.drain(..consumed);
                                    let reply = WsFrame {
                                        fin: true,
                                        rsv: 0,
                                        opcode: frame.opcode,
                                        masked: false,
                                        masking_key: None,
                                        payload: [b"echo:".as_slice(), &frame.payload].concat(),
                                    };
                                    let _ = sock.write_all(&reply.encode()).await;
                                    break;
                                }
                            }
                        }
                    }
                    return;
                }

                // Vulnerable test fixture route for active & passive scanner verification
                if req_str.starts_with("GET /vuln?") {
                    let first = req_str.lines().next().unwrap_or("");
                    let body = if (first.contains('\'') || first.contains("%27")) && !first.contains("spdr_ref_") {
                        "Database error: SQLSTATE[42000] syntax error near quote".to_string()
                    } else {
                        format!("<html><body>Result: {first} api_key=TESTSECRETKEY1234567890 AKIAABCDEFGHIJKLMNOP -----BEGIN PRIVATE KEY-----</body></html>")
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=notsecure-httponly\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }

                // Echo exact raw request bytes back in response body so tests verify zero normalization
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    req.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&req).await;
            });
        }
    });
    (port, handle)
}

async fn spawn_https_server(ca: &CertificateAuthority) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cfg = ca.server_config_for_host("127.0.0.1").unwrap();
    let acceptor = TlsAcceptor::from(cfg);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut buf = Vec::new();
                let Ok(Some(req)) = read_raw_http_request(&mut tls, &mut buf).await else {
                    return;
                };
                let request_line = String::from_utf8_lossy(&req).lines().next().unwrap_or("").to_string();
                let path = request_line.split_whitespace().nth(1).unwrap_or("");
                let hsts = match path {
                    "/hsts-zero" => "Strict-Transport-Security: max-age=0; includeSubDomains\r\n",
                    "/hsts-good" => "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n",
                    "/hsts-invalid" => "Strict-Transport-Security: max-age=abc\r\nStrict-Transport-Security: max-age=31536000\r\n",
                    "/hsts-first-zero" => "Strict-Transport-Security: max-age=0\r\nStrict-Transport-Security: max-age=31536000\r\n",
                    "/hsts-first-positive" => "Strict-Transport-Security: max-age=31536000\r\nStrict-Transport-Security: max-age=0\r\n",
                    _ => "",
                };
                let nosniff = match path {
                    "/nosniff-good" => "X-Content-Type-Options: NoSnIfF\r\n",
                    "/nosniff-bad" => "X-Content-Type-Options: x-nosniff-value\r\n",
                    _ => "",
                };
                let xfo = match path {
                    "/xfo-good" => "X-Frame-Options: DENY\r\n",
                    "/xfo-bad" => "X-Frame-Options: ALLOW-FROM https://example.invalid\r\n",
                    _ => "",
                };
                let csp = match path {
                    "/csp-good" => "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n",
                    "/csp-bad" => "Content-Security-Policy: report-uri https://example.invalid/frame-ancestors\r\n",
                    "/csp-open" => "Content-Security-Policy: frame-ancestors *\r\n",
                    "/csp-inline" => "Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline' https:\r\n",
                    "/csp-inline-nonce" => "Content-Security-Policy: script-src 'unsafe-inline' 'nonce-synthetic-private'\r\n",
                    "/csp-inline-restrict" => "Content-Security-Policy: script-src 'unsafe-inline'\r\nContent-Security-Policy: script-src 'self'\r\n",
                    "/csp-inline-elem" => "Content-Security-Policy: script-src 'unsafe-inline'; script-src-elem 'self'\r\n",
                    _ => "",
                };
                let referrer = match path {
                    "/referrer-unsafe" => "Referrer-Policy: strict-origin, unsafe-url\r\n",
                    "/referrer-safe" => "Referrer-Policy: unsafe-url, strict-origin-when-cross-origin\r\n",
                    "/referrer-fallback" => "Referrer-Policy: no-referrer\r\nReferrer-Policy: unsafe-url, future-policy\r\n",
                    "/referrer-unknown" => "Referrer-Policy: unsafe-urlish\r\n",
                    _ => "",
                };
                let cookie = match path {
                    "/cookie-partitioned-bad" => "Set-Cookie: control=synthetic-cookie-value; Partitioned; Secure\r\nSet-Cookie: sid=synthetic-cookie-value; Partitioned\r\n",
                    "/cookie-partitioned-good" => "Set-Cookie: sid=synthetic-cookie-value; Secure; Partitioned\r\n",
                    "/cookie-none-bad" => "Set-Cookie: sid=synthetic-cookie-value; HttpOnly; SameSite=None\r\n",
                    "/cookie-none-good" => "Set-Cookie: sid=synthetic-cookie-value; HttpOnly; SameSite=None; Secure\r\n",
                    "/cookie-secure-bad" => "Set-Cookie: __Secure-sid=synthetic-cookie-value; HttpOnly\r\n",
                    "/cookie-host-bad" => "Set-Cookie: __Host-sid=synthetic-cookie-value; Secure; HttpOnly; Domain=example.invalid; Path=/nested\r\n",
                    "/cookie-host-good" => "Set-Cookie: __Host-sid=synthetic-cookie-value; Secure; HttpOnly; Path=/\r\n",
                    _ => "",
                };
                let content_type = if path.starts_with("/nosniff-") || path.starts_with("/xfo-")
                    || path.starts_with("/csp-") || path.starts_with("/style-")
                    || path.starts_with("/mix-")
                    || path.starts_with("/referrer-") {
                    "text/html"
                } else {
                    "text/plain"
                };
                let style = match path {
                    "/style-http" => "<link href='http://cdn.invalid/main.css?token=synthetic-secret' rel='stylesheet'>",
                    "/style-https" => "<link rel='stylesheet' href='https://cdn.invalid/main.css'>",
                    "/style-alternate" => "<link rel='alternate' href='http://cdn.invalid/alternate.css'>",
                    "/style-data-rel" => "<link data-rel='stylesheet' href='http://cdn.invalid/fake.css'>",
                    "/mix-script-http" => "<script src=http://cdn.invalid/app.js?token=synthetic-secret></script>",
                    "/mix-iframe-http" => "<iframe src='http://cdn.invalid/frame?token=synthetic-secret'></iframe>",
                    "/mix-form-http" => "<form action=http://cdn.invalid/login?token=synthetic-secret method=post></form>",
                    "/mix-data-src" => "<script data-src='http://cdn.invalid/fake.js'></script>",
                    "/mix-comment" => "<!-- <iframe src='http://cdn.invalid/comment'> -->",
                    "/mix-script-https" => "<script src='https://cdn.invalid/app.js'></script>",
                    _ => "",
                };
                let body = if style.is_empty() { format!("TLS-OK:{}", req.len()) }
                    else { format!("<html><body>TLS-OK:{}{style}</body></html>", req.len()) };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n{hsts}{nosniff}{xfo}{csp}{referrer}{cookie}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.flush().await;
            });
        }
    });
    (port, handle)
}

fn setup_ctx() -> (Arc<SqliteStore>, Arc<ProxyContext>, String, String) {
    ensure_crypto_provider();
    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let proj = store.create_project("test-proj", "loopback test", "dean").unwrap();
    let task = store
        .create_task(&TaskRecord {
            id: new_id(),
            project_id: proj.id.clone(),
            title: "Integration run".into(),
            description: String::new(),
            status: "open".into(),
            assignee: "fabian".into(),
            external_ref: "TEST-1".into(),
            created_by: "dean".into(),
            created_at_ms: now_ms(),
            updated_at_ms: now_ms(),
        })
        .unwrap();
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
        active_task_id: RwLock::new(Some(task.id.clone())),
        default_actor_name: RwLock::new("browser-user".into()),
        upstream_proxy: RwLock::new(None),
        wire_limits: RwLock::new(spidertron_proxy::WireReadLimits::default()),
        credential_resolver: RwLock::new(None),
    });
    (store, ctx, proj.id, task.id)
}

#[tokio::test]
async fn directory_listing_requires_matching_index_structure_on_loopback_target() {
    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let first_line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let (status, content_type, body) = match path {
                    "/files/" => ("200 OK", "text/html", "<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1><pre><a href=\"../\">../</a><a href=\"synthetic-private.db\">synthetic-private.db</a></pre></body></html>"),
                    "/fancy/" => ("200 OK", "text/html", "<html><title>Index of /fancy/</title><h1>Index of /fancy/</h1><table><tr><td><a href='report.txt'>report.txt</a></td></tr></table></html>"),
                    "/quoted/" => ("200 OK", "text/html", "<html><title>Index of /quoted/</title><h1>Docs</h1><p>Example: Index of /quoted/</p><a href='report.txt'>report.txt</a></html>"),
                    "/mismatch/" => ("200 OK", "text/html", "<html><title>Index of /other/</title><h1>Index of /other/</h1><pre><a href='report.txt'>report.txt</a></pre></html>"),
                    "/parent/" => ("200 OK", "text/html", "<html><title>Index of /parent/</title><h1>Index of /parent/</h1><pre><a href='../'>../</a></pre></html>"),
                    "/plain/" => ("200 OK", "text/plain", "<html><title>Index of /plain/</title><h1>Index of /plain/</h1><pre><a href='report.txt'>report.txt</a></pre></html>"),
                    "/missing/" => ("404 Not Found", "text/html", "<html><title>Index of /missing/</title><h1>Index of /missing/</h1><pre><a href='report.txt'>report.txt</a></pre></html>"),
                    _ => ("200 OK", "text/html", "<html><title>Index of /post/</title><h1>Index of /post/</h1><pre><a href='report.txt'>report.txt</a></pre></html>"),
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    for (method, path, expected) in [
        ("GET", "/files/", true), ("GET", "/fancy/", true),
        ("GET", "/quoted/", false), ("GET", "/mismatch/", false),
        ("GET", "/parent/", false), ("GET", "/plain/", false),
        ("GET", "/missing/", false), ("POST", "/post/", false),
    ] {
        let raw_request = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").into_bytes();
        let outcome = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        let findings = run_passive_checks(store.clone(), ctx.events.clone(), &project_id,
            &outcome.exchange.id, None);
        let matching: Vec<_> = findings.iter().filter(|finding|
            finding.rule_id == "passive.directory_listing").collect();
        assert_eq!(matching.len(), usize::from(expected), "{method} {path}: {findings:?}");
        for finding in matching {
            assert_eq!(finding.exchange_id.as_deref(), Some(outcome.exchange.id.as_str()));
            assert!(!finding.evidence.contains("synthetic-private.db"));
        }
    }
    server.abort();
}

#[tokio::test]
async fn authenticated_shared_cache_policy_marks_only_explicit_unblocked_responses() {
    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let path = String::from_utf8_lossy(&raw).lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                let cache = match path.as_str() {
                    "/auth-public" | "/anon-public" | "/auth-401" | "/auth-text"
                        | "/cookie-public" | "/cookie-text" | "/cookie-401" | "/cookie-auth" => "Cache-Control: public, max-age=60\r\n",
                    "/auth-smaxage" | "/cookie-smaxage" => "Cache-Control: s-maxage=60\r\n",
                    "/auth-private" | "/cookie-private" => "Cache-Control: public\r\nCache-Control: private\r\n",
                    "/auth-nostore" | "/cookie-nostore" => "Cache-Control: s-maxage=60, no-store\r\n",
                    _ => "Cache-Control: publicity=1, s-maxage=0\r\n",
                };
                let status = if path == "/auth-401" || path == "/cookie-401"
                    { "401 Unauthorized" } else { "200 OK" };
                let content_type = if path == "/auth-text" || path == "/cookie-text"
                    { "text/plain" } else { "application/json" };
                let cookie = if path.starts_with("/cookie-") {
                    "Set-Cookie: sid=synthetic-private-cookie; Secure; HttpOnly\r\n"
                } else { "" };
                let body = "{\"account\":\"synthetic\"}";
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{cache}{cookie}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    for (path, expected) in [
        ("/auth-public", true), ("/auth-smaxage", true),
        ("/auth-private", false), ("/auth-nostore", false),
        ("/anon-public", false), ("/auth-401", false),
        ("/auth-publicity", false), ("/auth-text", false),
    ] {
        let authorization = if path == "/anon-public" { "" }
            else { "Authorization: Bearer synthetic-private-token\r\n" };
        let raw_request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{authorization}Connection: close\r\n\r\n").into_bytes();
        let outcome = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        let findings = run_passive_checks(store.clone(), ctx.events.clone(), &project_id,
            &outcome.exchange.id, None);
        let cache_findings: Vec<_> = findings.iter()
            .filter(|finding| finding.rule_id == "passive.authenticated_shared_cache").collect();
        assert_eq!(cache_findings.len(), usize::from(expected), "{path}: {findings:?}");
        for finding in cache_findings {
            assert_eq!(finding.exchange_id.as_deref(), Some(outcome.exchange.id.as_str()));
            assert!(!finding.evidence.contains("synthetic-private-token"));
            assert!(finding.evidence.contains(path));
        }
    }
    for (path, expected) in [
        ("/cookie-public", true), ("/cookie-smaxage", true),
        ("/cookie-private", false), ("/cookie-nostore", false),
        ("/cookie-no", false), ("/cookie-text", false),
        ("/cookie-401", false), ("/cookie-auth", false),
    ] {
        let authorization = if path == "/cookie-auth" {
            "Authorization: Bearer synthetic-private-token\r\n"
        } else { "" };
        let raw_request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{authorization}Connection: close\r\n\r\n").into_bytes();
        let outcome = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        let findings = run_passive_checks(store.clone(), ctx.events.clone(), &project_id,
            &outcome.exchange.id, None);
        let matching: Vec<_> = findings.iter().filter(|finding|
            finding.rule_id == "passive.set_cookie_shared_cache").collect();
        assert_eq!(matching.len(), usize::from(expected), "{path}: {findings:?}");
        for finding in matching {
            assert_eq!(finding.exchange_id.as_deref(), Some(outcome.exchange.id.as_str()));
            assert!(finding.evidence.contains(path));
            assert!(!finding.evidence.contains("synthetic-private-cookie"));
            assert!(!finding.evidence.contains("synthetic-private-token"));
        }
    }
    server.abort();
}

#[tokio::test]
async fn repeated_https_cookie_headers_keep_distinct_missing_flags_in_one_finding() {
    let (store, ctx, project_id, task_id) = setup_ctx();
    let (port, server) = spawn_https_server(&ctx.ca).await;
    let raw = format!("GET /cookie-partitioned-bad HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    let captured = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
        project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
        use_tls: true, raw_request: raw.into_bytes(), auto_content_length: false, source: TrafficSource::Replay,
        attribution: ActorAttribution::new("tester", ActorKind::Human, Some(task_id)),
        parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
        protocol: Default::default(), raw_h2_headers: None, session_id: None, protected_fields: Vec::new(),
    }).await;
    assert_eq!(captured.exchange.status_code, Some(200));
    server.abort();
    let audit = || run_passive_checks(store.clone(), ctx.events.clone(), &project_id, &captured.exchange.id, None);
    let findings = audit();
    let cookies: Vec<_> = findings.iter().filter(|f| f.rule_id == "passive.insecure_cookie").collect();
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0].evidence, "Set-Cookie header #1 omits HttpOnly\nSet-Cookie header #2 omits HttpOnly, Secure");
    assert!(audit().is_empty());
}

#[tokio::test]
async fn cleartext_cookie_finding_covers_api_and_redirect_responses_without_cookie_values() {
    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let path = String::from_utf8_lossy(&raw).lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                let cookie = if path == "/api-cookie" || path == "/redirect-cookie" {
                    "Set-Cookie: sid=synthetic-private-cookie; Secure; HttpOnly\r\n"
                } else { "" };
                let status = if path == "/redirect-cookie" { "302 Found" } else { "200 OK" };
                let body = "{}";
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{cookie}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    for (path, expected) in [("/api-cookie", true), ("/redirect-cookie", true),
        ("/no-cookie", false)] {
        let raw_request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").into_bytes();
        let outcome = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        let findings = run_passive_checks(store.clone(), ctx.events.clone(), &project_id,
            &outcome.exchange.id, None);
        let matching: Vec<_> = findings.iter().filter(|finding|
            finding.rule_id == "passive.cleartext_cookie").collect();
        assert_eq!(matching.len(), usize::from(expected), "{path}: {findings:?}");
        for finding in matching {
            assert_eq!(finding.exchange_id.as_deref(), Some(outcome.exchange.id.as_str()));
            assert!(finding.evidence.contains(path));
            assert!(!finding.evidence.contains("synthetic-private-cookie"));
        }
    }
    server.abort();
}

#[tokio::test]
async fn end_to_end_http_https_intercept_replay_ws_fuzz_and_scan() {
    let (store, ctx, project_id, task_id) = setup_ctx();
    let (http_port, _h1) = spawn_echo_http_server().await;
    let upstream_ca = CertificateAuthority::generate_new().unwrap();
    let (https_port, _h2) = spawn_https_server(&upstream_ca).await;

    let proxy = ProxyServer::start("127.0.0.1:0", Arc::clone(&ctx)).await.unwrap();
    let proxy_addr = proxy.local_addr();

    // 1. Plain HTTP proxy with raw odd-cased & duplicate headers + agent Proxy-Authorization attribution
    {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let auth = STANDARD.encode(format!("fabian:{task_id}"));
        let raw_req = format!(
            "POST http://127.0.0.1:{http_port}/raw-test HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nProxy-Authorization: Basic {auth}\r\nx-CuStOm-CaSe: One\r\nx-CuStOm-CaSe: Two\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
        );
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let resp = read_raw_http_response(&mut s, &mut buf, "POST").await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("x-CuStOm-CaSe: One"));
        assert!(resp_str.contains("x-CuStOm-CaSe: Two"));
        assert!(!resp_str.contains("Proxy-Authorization"));

        let list = store.list_exchanges(&project_id, &ExchangeFilter::default()).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].actor_name, "fabian");
        assert_eq!(list[0].actor_kind, ActorKind::Agent);
        // No credential was checked: the name is the client's claim, and stays labelled so.
        assert_eq!(list[0].attribution_basis, spidertron_core::attribution::AttributionBasis::ProxyClaim);
        assert_eq!(list[0].task_id.as_deref(), Some(task_id.as_str()));
    }

    // 2. HTTPS CONNECT MITM verified against Spidertron's exported Root CA
    for path in ["/secure", "/hsts-zero", "/hsts-good", "/hsts-invalid", "/hsts-first-zero", "/hsts-first-positive", "/nosniff-good", "/nosniff-bad", "/xfo-good", "/xfo-bad", "/csp-good", "/csp-bad", "/csp-open", "/csp-inline", "/csp-inline-nonce", "/csp-inline-restrict", "/csp-inline-elem", "/cookie-partitioned-bad", "/cookie-partitioned-good", "/cookie-none-bad", "/cookie-none-good", "/cookie-secure-bad", "/cookie-host-bad", "/cookie-host-good", "/style-http", "/style-https", "/style-alternate", "/style-data-rel", "/mix-script-http", "/mix-iframe-http", "/mix-form-http", "/mix-data-src", "/mix-comment", "/mix-script-https", "/referrer-unsafe", "/referrer-safe", "/referrer-fallback", "/referrer-unknown"] {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let connect = format!("CONNECT 127.0.0.1:{https_port} HTTP/1.1\r\nHost: 127.0.0.1:{https_port}\r\n\r\n");
        s.write_all(connect.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let conn_resp = read_raw_http_response(&mut s, &mut buf, "CONNECT").await.unwrap();
        assert!(String::from_utf8_lossy(&conn_resp).starts_with("HTTP/1.1 200"));

        let mut root_store = RootCertStore::empty();
        root_store.add(CertificateDer::from(ctx.ca.cert_der().to_vec())).unwrap();
        let client_cfg = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let mut tls = connector
            .connect(ServerName::try_from("127.0.0.1".to_string()).unwrap(), s)
            .await
            .unwrap();
        tls.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{https_port}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();
        let mut tbuf = Vec::new();
        let resp = read_raw_http_response(&mut tls, &mut tbuf, "GET").await.unwrap();
        assert!(String::from_utf8_lossy(&resp).contains("TLS-OK:"));
    }
    let https_exchanges = store.list_exchanges(&project_id, &ExchangeFilter::default()).unwrap();
    let zero = https_exchanges.iter().find(|exchange| exchange.path == "/hsts-zero").unwrap();
    let good = https_exchanges.iter().find(|exchange| exchange.path == "/hsts-good").unwrap();
    let invalid = https_exchanges.iter().find(|exchange| exchange.path == "/hsts-invalid").unwrap();
    let first_zero = https_exchanges.iter().find(|exchange| exchange.path == "/hsts-first-zero").unwrap();
    let first_positive = https_exchanges.iter().find(|exchange| exchange.path == "/hsts-first-positive").unwrap();
    let _ = run_passive_checks(store.clone(), ctx.events.clone(), &project_id, &zero.id, None);
    let _ = run_passive_checks(store.clone(), ctx.events.clone(), &project_id, &good.id, None);
    for exchange in [invalid, first_zero, first_positive] {
        let _ = run_passive_checks(store.clone(), ctx.events.clone(), &project_id, &exchange.id, None);
    }
    let hsts_findings = store.list_findings(&project_id).unwrap();
    assert!(hsts_findings.iter().any(|finding|
        finding.rule_id == "passive.disabled_hsts" && finding.exchange_id.as_deref() == Some(&zero.id)),
        "zero-age HSTS was not reported: {hsts_findings:?}");
    assert!(!hsts_findings.iter().any(|finding|
        finding.exchange_id.as_deref() == Some(&good.id)
            && matches!(finding.rule_id.as_str(), "passive.disabled_hsts" | "passive.missing_hsts" | "passive.invalid_hsts")),
        "positive HSTS policy was misreported: {hsts_findings:?}");
    assert!(hsts_findings.iter().any(|finding|
        finding.rule_id == "passive.invalid_hsts" && finding.exchange_id.as_deref() == Some(&invalid.id)),
        "invalid first HSTS field was not reported: {hsts_findings:?}");
    assert!(hsts_findings.iter().any(|finding|
        finding.rule_id == "passive.disabled_hsts" && finding.exchange_id.as_deref() == Some(&first_zero.id)),
        "first zero-age HSTS field was not reported: {hsts_findings:?}");
    assert!(!hsts_findings.iter().any(|finding|
        finding.exchange_id.as_deref() == Some(&first_positive.id)
            && matches!(finding.rule_id.as_str(), "passive.disabled_hsts" | "passive.invalid_hsts")),
        "positive first HSTS field was misreported: {hsts_findings:?}");
    let nosniff_good = https_exchanges.iter().find(|exchange| exchange.path == "/nosniff-good").unwrap();
    let nosniff_bad = https_exchanges.iter().find(|exchange| exchange.path == "/nosniff-bad").unwrap();
    let _ = run_passive_checks(store.clone(), ctx.events.clone(), &project_id, &nosniff_good.id, None);
    let _ = run_passive_checks(store.clone(), ctx.events.clone(), &project_id, &nosniff_bad.id, None);
    let nosniff_findings = store.list_findings(&project_id).unwrap();
    assert!(nosniff_findings.iter().any(|finding|
        finding.rule_id == "passive.missing_x_content_type_options"
            && finding.exchange_id.as_deref() == Some(&nosniff_bad.id)),
        "ineffective nosniff value was not reported: {nosniff_findings:?}");
    assert!(!nosniff_findings.iter().any(|finding|
        finding.rule_id == "passive.missing_x_content_type_options"
            && finding.exchange_id.as_deref() == Some(&nosniff_good.id)),
        "effective nosniff value was misreported: {nosniff_findings:?}");
    let xfo_good = https_exchanges.iter().find(|exchange| exchange.path == "/xfo-good").unwrap();
    let xfo_bad = https_exchanges.iter().find(|exchange| exchange.path == "/xfo-bad").unwrap();
    let _ = run_passive_checks(store.clone(), ctx.events.clone(), &project_id, &xfo_good.id, None);
    let _ = run_passive_checks(store.clone(), ctx.events.clone(), &project_id, &xfo_bad.id, None);
    let xfo_findings = store.list_findings(&project_id).unwrap();
    assert!(xfo_findings.iter().any(|finding|
        finding.rule_id == "passive.missing_clickjacking_protection"
            && finding.exchange_id.as_deref() == Some(&xfo_bad.id)),
        "obsolete X-Frame-Options value was not reported: {xfo_findings:?}");
    assert!(!xfo_findings.iter().any(|finding|
        finding.rule_id == "passive.missing_clickjacking_protection"
            && finding.exchange_id.as_deref() == Some(&xfo_good.id)),
        "effective X-Frame-Options value was misreported: {xfo_findings:?}");
    let csp_good = https_exchanges.iter().find(|exchange| exchange.path == "/csp-good").unwrap();
    let csp_bad = https_exchanges.iter().find(|exchange| exchange.path == "/csp-bad").unwrap();
    let csp_open = https_exchanges.iter().find(|exchange| exchange.path == "/csp-open").unwrap();
    for exchange in [csp_good, csp_bad, csp_open] {
        let _ = run_passive_checks(store.clone(), ctx.events.clone(), &project_id, &exchange.id, None);
    }
    let csp_findings = store.list_findings(&project_id).unwrap();
    for exchange in [csp_bad, csp_open] {
        assert!(csp_findings.iter().any(|finding|
            finding.rule_id == "passive.missing_clickjacking_protection"
                && finding.exchange_id.as_deref() == Some(&exchange.id)),
            "ineffective CSP frame-ancestors policy was not reported: {csp_findings:?}");
    }
    assert!(!csp_findings.iter().any(|finding|
        finding.rule_id == "passive.missing_clickjacking_protection"
            && finding.exchange_id.as_deref() == Some(&csp_good.id)),
        "restrictive CSP frame-ancestors was misreported: {csp_findings:?}");
    for (path, expected) in [
        ("/csp-inline", true), ("/csp-inline-nonce", false),
        ("/csp-inline-restrict", false), ("/csp-inline-elem", false),
    ] {
        let exchange = https_exchanges.iter().find(|exchange| exchange.path == path).unwrap();
        let _ = run_passive_checks(store.clone(), ctx.events.clone(), &project_id, &exchange.id, None);
        let findings = store.list_findings(&project_id).unwrap();
        let matching: Vec<_> = findings.iter().filter(|finding|
            finding.rule_id == "passive.csp_allows_unsafe_inline_script"
                && finding.exchange_id.as_deref() == Some(exchange.id.as_str())).collect();
        assert_eq!(matching.len(), usize::from(expected), "{path}: {findings:?}");
        assert!(matching.iter().all(|finding| !finding.evidence.contains("synthetic-private")));
    }

    for (path, rejected) in [
        ("/cookie-partitioned-bad", true), ("/cookie-partitioned-good", false),
        ("/cookie-none-bad", true), ("/cookie-none-good", false),
        ("/cookie-secure-bad", true), ("/cookie-host-bad", true),
        ("/cookie-host-good", false),
    ] {
        let exchange = https_exchanges.iter().find(|exchange| exchange.path == path).unwrap();
        let _ = run_passive_checks(store.clone(), ctx.events.clone(), &project_id, &exchange.id, None);
        let findings = store.list_findings(&project_id).unwrap();
        assert!(!findings.iter().any(|finding|
            finding.rule_id == "passive.cleartext_cookie"
                && finding.exchange_id.as_deref() == Some(exchange.id.as_str())),
            "HTTPS cookie misreported as cleartext: {path}");
        let matching: Vec<_> = findings.iter().filter(|finding|
            finding.rule_id == "passive.rejected_cookie_attributes"
                && finding.exchange_id.as_deref() == Some(exchange.id.as_str())).collect();
        assert_eq!(!matching.is_empty(), rejected, "{path}: {findings:?}");
        for finding in matching {
            assert_eq!(finding.exchange_id.as_deref(), Some(exchange.id.as_str()));
            assert!(!finding.evidence.contains("synthetic-cookie-value"), "{finding:?}");
        }
    }
    for (path, expected) in [
        ("/style-http", true), ("/style-https", false),
        ("/style-alternate", false), ("/style-data-rel", false),
        ("/mix-script-http", true), ("/mix-iframe-http", true),
        ("/mix-form-http", true), ("/mix-data-src", false),
        ("/mix-comment", false), ("/mix-script-https", false),
    ] {
        let exchange = https_exchanges.iter().find(|exchange| exchange.path == path).unwrap();
        let _ = run_passive_checks(store.clone(), ctx.events.clone(), &project_id, &exchange.id, None);
        let findings = store.list_findings(&project_id).unwrap();
        let matching: Vec<_> = findings.iter().filter(|finding|
            finding.rule_id == "passive.mixed_content"
                && finding.exchange_id.as_deref() == Some(exchange.id.as_str())).collect();
        assert_eq!(!matching.is_empty(), expected, "{path}: {findings:?}");
        for finding in matching {
            assert!(!finding.evidence.contains("synthetic-secret"), "{finding:?}");
            assert!(!finding.evidence.contains("cdn.invalid"), "{finding:?}");
        }
    }
    for (path, expected) in [
        ("/referrer-unsafe", true), ("/referrer-safe", false),
        ("/referrer-fallback", true), ("/referrer-unknown", false),
    ] {
        let exchange = https_exchanges.iter().find(|exchange| exchange.path == path).unwrap();
        let _ = run_passive_checks(store.clone(), ctx.events.clone(), &project_id, &exchange.id, None);
        let findings = store.list_findings(&project_id).unwrap();
        let matching: Vec<_> = findings.iter().filter(|finding|
            finding.rule_id == "passive.unsafe_referrer_policy"
                && finding.exchange_id.as_deref() == Some(exchange.id.as_str())).collect();
        assert_eq!(!matching.is_empty(), expected, "{path}: {findings:?}");
        for finding in matching {
            assert!(finding.evidence.contains(path), "{finding:?}");
            assert!(!finding.evidence.contains("future-policy"), "{finding:?}");
        }
    }

    // 3. Live Intercept: hold, mutate raw bytes, forward, verify upstream got modified bytes
    {
        ctx.intercept.set_config(true, Some(false), Some(false));
        let client_task = tokio::spawn(async move {
            let mut s = TcpStream::connect(proxy_addr).await.unwrap();
            let req = format!(
                "POST http://127.0.0.1:{http_port}/intercept HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nContent-Length: 4\r\nConnection: close\r\n\r\norig"
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            read_raw_http_response(&mut s, &mut buf, "POST").await.unwrap()
        });

        let pending_id = loop {
            let items = ctx.intercept.list_pending(&project_id);
            if !items.is_empty() {
                break items[0].id.clone();
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        };

        let edited = format!(
            "POST /intercept HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nX-Edited: yes\r\nContent-Length: 4\r\nConnection: close\r\n\r\nmodified-body"
        )
        .into_bytes();
        ctx.intercept.forward(&pending_id, Some(edited), true).unwrap();
        let resp = client_task.await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("X-Edited: yes"));
        assert!(resp_str.contains("Content-Length: 13"));
        assert!(resp_str.contains("modified-body"));
        ctx.intercept.set_config(false, Some(false), Some(false));
    }

    // 4. WebSocket 101 Upgrade + Frame Logging
    {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{http_port}/ws HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let resp = read_raw_http_response(&mut s, &mut buf, "GET").await.unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 101"));

        let f = WsFrame {
            fin: true,
            rsv: 0,
            opcode: 0x1,
            masked: true,
            masking_key: Some([1, 2, 3, 4]),
            payload: b"ping-spider".to_vec(),
        };
        s.write_all(&f.encode()).await.unwrap();
        let mut tmp = [0u8; 256];
        let n = s.read(&mut tmp).await.unwrap();
        let (reply, _) = WsFrame::decode(&tmp[..n]).unwrap();
        assert_eq!(reply.payload, b"echo:ping-spider");
        drop(s);

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let ws_exchanges = store
            .list_exchanges(
                &project_id,
                &ExchangeFilter {
                    websockets_only: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(ws_exchanges.len(), 1);
        let frames = store.list_ws_frames(&project_id, &ws_exchanges[0].id).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].payload_text, "ping-spider");
        assert_eq!(frames[1].payload_text, "echo:ping-spider");
    }

    // 5. Raw Replay with manual non-standard Content-Length preserved vs auto-updated
    let replay_out = send_raw_request(
        store.clone(),
        ctx.events.clone(),
        ReplayRequestParams {
            project_id: project_id.clone(),
            target_host: "127.0.0.1".into(),
            target_port: http_port,
            use_tls: false,
            raw_request: format!(
                "GET /vuln?q=hello HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None,
            run_passive: true,
            connect_ip: None,
            sni_override: None,
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id: None,
            protected_fields: Vec::new(),
        },
    )
    .await;
    assert_eq!(replay_out.exchange.status_code, Some(200));

    // Wait briefly for async passive checks on /vuln?q=hello
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let passive_findings = store.list_findings(&project_id).unwrap();
    assert!(passive_findings.iter().any(|f| f.rule_id == "passive.missing_csp"));
    assert!(passive_findings.iter().any(|f| f.rule_id == "passive.insecure_cookie"));
    let cookie_finding = passive_findings.iter().find(|f| f.rule_id == "passive.insecure_cookie").unwrap();
    assert!(cookie_finding.evidence.contains("omits HttpOnly"), "{}", cookie_finding.evidence);
    assert!(!cookie_finding.evidence.contains("notsecure-httponly"), "{}", cookie_finding.evidence);
    assert!(passive_findings.iter().any(|f| f.rule_id == "passive.leaked_secret_token"));
    for rule in ["passive.leaked_secret_token", "passive.leaked_aws_key", "passive.leaked_private_key"] {
        let finding = passive_findings.iter().find(|finding| finding.rule_id == rule).unwrap();
        assert!(finding.evidence.contains("decoded response-body byte offset"), "{}", finding.evidence);
        for secret in ["TESTSECRETKEY1234567890", "AKIAABCDEFGHIJKLMNOP", "BEGIN PRIVATE KEY"] {
            assert!(!finding.evidence.contains(secret), "{} copied {secret}", finding.evidence);
        }
        assert_eq!(finding.exchange_id.as_deref(), Some(replay_out.exchange.id.as_str()));
    }

    // 6. Active Scanner: refuses out-of-scope first, succeeds after adding explicit include scope
    let refused = run_active_scan(
        store.clone(),
        ctx.events.clone(),
        ActiveScanRequest {
            project_id: project_id.clone(),
            exchange_id: replay_out.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
            allow_state_changing: false,
        },
    )
    .await;
    assert!(refused.is_err());

    store
        .upsert_scope_rule(
            &ScopeRule {
                id: new_id(),
                project_id: project_id.clone(),
                rule_type: ScopeRuleType::Include,
                scheme: Some("http".into()),
                host_pattern: "127.0.0.1".into(),
                port: Some(http_port),
                path_pattern: None,
                is_regex: false,
                enabled: true,
                priority: 0,
            },
            "dean",
        )
        .unwrap();

    let active_summary = run_active_scan(
        store.clone(),
        ctx.events.clone(),
        ActiveScanRequest {
            project_id: project_id.clone(),
            exchange_id: replay_out.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
            allow_state_changing: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(active_summary.probes_sent, 3);
    assert!(active_summary.findings.iter().any(|f| f.rule_id == "active.reflected_html_marker"));
    assert!(active_summary.findings.iter().any(|f| f.rule_id == "active.sql_error_anomaly"));

    // 7. Automate / Fuzzer (Cluster Bomb) logs every single request to exchanges AND fuzz_results
    let runner = Arc::new(AutomateRunner::new());
    let job = runner
        .start_job(
            store.clone(),
            ctx.events.clone(),
            StartFuzzRequest {
                project_id: project_id.clone(),
                name: "Loopback fuzz".into(),
                target_host: "127.0.0.1".into(),
                target_port: http_port,
                use_tls: false,
                attack_mode: AttackMode::ClusterBomb,
                template_raw: format!(
                    "GET /fuzz?a=§1§&b=§2§ HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: close\r\n\r\n"
                )
                .into_bytes(),
                payload_sets: vec![vec!["foo".into(), "bar".into()], vec!["10".into(), "20".into()]],
                grep_pattern: "bar&b=20".into(),
                concurrency: 2,
                delay_ms: 0,
                auto_content_length: true,
                attribution: ActorAttribution::new("fuzz-agent", ActorKind::Agent, Some(task_id.clone())),
                session_id: None,
                pool_id: None,
                require_in_scope: false,
            },
        )
        .unwrap();

    loop {
        let j = store.get_fuzz_job(&project_id, &job.id).unwrap().unwrap();
        if j.status == "completed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let results = store.list_fuzz_results(&project_id, &job.id).unwrap();
    assert_eq!(results.len(), 4);
    assert_eq!(results.iter().filter(|r| r.grep_matched).count(), 1);
    let fuzz_exchanges = store
        .list_exchanges(
            &project_id,
            &ExchangeFilter {
                actor_name: Some("fuzz-agent".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(fuzz_exchanges.len(), 4);

    proxy.shutdown();
}

#[tokio::test]
async fn active_signals_compare_baselines_on_synthetic_vulnerable_and_fixed_targets() {
    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break; };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let first = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                let path = first.split_whitespace().nth(1).unwrap_or("/");
                let route = path.split('?').next().unwrap_or("/");
                let (content_type, extra_header, body) = match route {
                    "/sql-vulnerable" if path.contains('\'') => ("text/html", "", "SQLSTATE[42000] database syntax error".to_string()),
                    "/sql-vulnerable" => ("text/html", "", "<html>ready</html>".to_string()),
                    "/sql-existing" => ("text/html", "", "SQLSTATE[42000] database syntax error".to_string()),
                    "/sql-fixed" => ("text/html", "", "<html>ready</html>".to_string()),
                    "/syntax-only" if path.contains('\'') => ("text/html", "", "JavaScript syntax error".to_string()),
                    "/syntax-only" => ("text/html", "", "<html>ready</html>".to_string()),
                    "/reflect-plain" => ("text/plain", "", first.clone()),
                    "/reflect-html-escaped" => ("text/html", "", first.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")),
                    "/reflect-html" => ("text/html", "", format!("<html>{first}</html>")),
                    "/header-existing" => ("text/html", "X-Spidertron-Probe: 1\r\n", "<html>ready</html>".to_string()),
                    "/header-vulnerable" if path.contains("%0d%0a") => ("text/html", "X-Spidertron-Probe: 1\r\n", "<html>ready</html>".to_string()),
                    "/header-vulnerable" => ("text/html", "", "<html>ready</html>".to_string()),
                    _ => ("text/plain", "", "missing".to_string()),
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n{extra_header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });

    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    let failed_baseline = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
        project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: closed_port,
        use_tls: false,
        raw_request: format!("GET /unavailable?item=seed HTTP/1.1\r\nHost: 127.0.0.1:{closed_port}\r\nConnection: close\r\n\r\n").into_bytes(),
        auto_content_length: false, source: TrafficSource::Replay,
        attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
        parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
        protocol: Default::default(), raw_h2_headers: None, session_id: None,
        protected_fields: Vec::new(),
    }).await;
    assert!(failed_baseline.raw_response.is_empty());
    let rejected = run_active_scan(store.clone(), ctx.events.clone(), ActiveScanRequest {
        project_id: project_id.clone(), exchange_id: failed_baseline.exchange.id,
        attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
        allow_state_changing: false,
    }).await;
    assert!(rejected.unwrap_err().contains("valid baseline response"));

    let cases: &[(&str, &[&str])] = &[
        ("/sql-vulnerable", &["active.sql_error_anomaly"]),
        ("/sql-existing", &[]),
        ("/sql-fixed", &[]),
        ("/syntax-only", &[]),
        ("/reflect-plain", &[]),
        ("/reflect-html-escaped", &[]),
        ("/reflect-html", &["active.reflected_html_marker"]),
        ("/header-existing", &[]),
        ("/header-vulnerable", &["active.header_injection_check"]),
    ];
    for &(route, expected) in cases {
        let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false,
            raw_request: format!("GET {route}?item=seed HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").into_bytes(),
            auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        assert_eq!(base.exchange.status_code, Some(200), "{route}");
        let scan = run_active_scan(store.clone(), ctx.events.clone(), ActiveScanRequest {
            project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
            allow_state_changing: false,
        }).await.unwrap();
        assert_eq!(scan.probes_sent, 3, "{route}");
        assert_eq!(scan.check_registry_version, ACTIVE_CHECK_REGISTRY_VERSION);
        assert_eq!(scan.check_coverage.len(), 3, "{route}");
        assert!(!scan.incomplete, "{route}");
        for coverage in &scan.check_coverage {
            assert_eq!(coverage.status, CheckCoverageStatus::Completed, "{route}");
            assert_eq!(coverage.baseline_exchange_id, base.exchange.id);
            assert_eq!(coverage.insertion_point, "query:item");
            assert_eq!(coverage.probe_exchange_ids.len(), 1);
            assert_eq!(coverage.finding_ids.len(), usize::from(expected.contains(&coverage.check_id.as_str())));
            let probe = store.get_exchange(&project_id, &coverage.probe_exchange_ids[0]).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
        }
        let found: Vec<&str> = scan.findings.iter().map(|finding| finding.rule_id.as_str()).collect();
        assert_eq!(found, expected, "{route}: {found:?}");
        for finding in &scan.findings {
            assert_eq!(finding.confidence, "medium");
            assert!(finding.evidence.contains(&base.exchange.id));
            let probe_id = finding.exchange_id.as_deref().unwrap();
            let probe = store.get_exchange(&project_id, probe_id).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
        }
    }
    let probes = store.list_exchanges(&project_id, &ExchangeFilter {
        source: Some("scanner".into()), limit: 100, ..Default::default()
    }).unwrap();
    assert_eq!(probes.len(), cases.len() * 3);
    let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
        project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
        use_tls: false,
        raw_request: format!("GET /sql-fixed?item=seed&other=seed HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").into_bytes(),
        auto_content_length: false, source: TrafficSource::Replay,
        attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
        parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
        protocol: Default::default(), raw_h2_headers: None, session_id: None,
        protected_fields: Vec::new(),
    }).await;
    let limited = spidertron_proxy::scanner::run_active_scan_with_limits(store.clone(), ctx.events.clone(),
        ActiveScanRequest { project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())), allow_state_changing: false },
        4, None, None).await.unwrap();
    assert_eq!(limited.probes_sent, 4);
    assert_eq!(limited.check_coverage.len(), 6);
    assert_eq!(limited.check_coverage.iter().filter(|item| item.status == CheckCoverageStatus::Completed).count(), 4);
    assert_eq!(limited.check_coverage.iter().filter(|item| item.status == CheckCoverageStatus::Skipped).count(), 2);
    assert!(limited.check_coverage[4..].iter().all(|item| item.reason.as_deref() == Some("request budget exhausted") && item.probe_exchange_ids.is_empty()));
    assert!(limited.incomplete);
    target.abort();
}

#[tokio::test]
async fn recorded_post_forms_require_opt_in_and_probe_only_the_form_value() {
    use std::sync::Mutex;

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let observed = Arc::clone(&received);
    let target = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break; };
            let observed = Arc::clone(&observed);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let (_, offset, _) = spidertron_core::http::find_header_end(&raw).unwrap();
                let body = raw[offset..].to_vec();
                let vulnerable = raw.starts_with(b"POST /form-vulnerable ");
                observed.lock().unwrap().push(raw);
                let (extra_header, response_body) = if vulnerable && body.windows(b"spdr_ref_".len()).any(|part| part == b"spdr_ref_") {
                    ("", format!("<html>{}</html>", String::from_utf8_lossy(&body)))
                } else if vulnerable && body.contains(&b'\'') {
                    ("", "SQLSTATE[42000] database syntax error".to_string())
                } else if vulnerable && body.windows(b"%0d%0a".len()).any(|part| part == b"%0d%0a") {
                    ("X-Spidertron-Probe: 1\r\n", "<html>ready</html>".to_string())
                } else {
                    ("", "<html>ready</html>".to_string())
                };
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{extra_header}Content-Length: {}\r\nConnection: close\r\n\r\n{response_body}", response_body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for (route, expected_findings) in [("/form-vulnerable", 3), ("/form-fixed", 0)] {
        let body = b"item=seed&keep=%ff+raw";
        let raw_request = format!("POST {route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n", body.len()).into_bytes()
            .into_iter().chain(body.iter().copied()).collect();
        let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        assert_eq!(base.exchange.status_code, Some(200));
        let recorded_count = received.lock().unwrap().len();
        let request = ActiveScanRequest {
            project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
            allow_state_changing: false,
        };
        assert!(run_active_scan(store.clone(), ctx.events.clone(), request.clone()).await
            .unwrap_err().contains("explicit allow_state_changing"));
        assert_eq!(received.lock().unwrap().len(), recorded_count);
        let scan = spidertron_proxy::scanner::run_active_scan_with_limits(store.clone(), ctx.events.clone(), ActiveScanRequest {
            allow_state_changing: true, ..request
        }, 3, None, None).await.unwrap();
        assert_eq!(scan.probes_sent, 3);
        assert_eq!(scan.findings.len(), expected_findings);
        assert_eq!(scan.check_coverage.len(), 6);
        assert!(scan.incomplete);
        assert!(scan.check_coverage[3..].iter().all(|coverage|
            coverage.status == CheckCoverageStatus::Skipped
                && coverage.reason.as_deref() == Some("request budget exhausted")));
        for coverage in &scan.check_coverage[..3] {
            assert_eq!(coverage.insertion_point, "form:item");
            assert_eq!(coverage.status, CheckCoverageStatus::Completed);
            assert_eq!(coverage.baseline_exchange_id, base.exchange.id);
            let probe = store.get_exchange(&project_id, &coverage.probe_exchange_ids[0]).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
            assert!(probe.req_raw.starts_with(format!("POST {route} HTTP/1.1\r\n").as_bytes()));
            assert!(probe.req_raw.windows(b"&keep=%ff+raw".len()).any(|part| part == b"&keep=%ff+raw"));
            assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len()).any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
            let parsed = spidertron_core::http::parse_raw_request(&probe.req_raw).unwrap();
            assert_eq!(parsed.query, "");
            let (_, offset, _) = spidertron_core::http::find_header_end(&probe.req_raw).unwrap();
            assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap().parse::<usize>().unwrap(), probe.req_raw.len() - offset);
        }
        assert_eq!(received.lock().unwrap().len(), recorded_count + 3);
    }
    target.abort();
}

#[tokio::test]
async fn duplicate_named_query_and_form_occurrences_are_audited_independently() {
    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                let route = line.split_whitespace().nth(1).unwrap_or("/").split('?').next().unwrap_or("/");
                let (_, offset, _) = spidertron_core::http::find_header_end(&raw).unwrap();
                let values = if raw.starts_with(b"POST ") {
                    String::from_utf8_lossy(&raw[offset..]).to_string()
                } else {
                    line.split_once('?').and_then(|(_, tail)| tail.split_whitespace().next())
                        .unwrap_or("").to_string()
                };
                let second = values.split('&').filter_map(|part| part.split_once('='))
                    .filter(|(name, _)| *name == if raw.starts_with(b"POST ") { "item" } else { "q" })
                    .nth(1).map(|(_, value)| value).unwrap_or("");
                let body = if route.ends_with("vulnerable") && second.starts_with("spdr_ref_") {
                    format!("<html>{second}</html>")
                } else { "<html>ready</html>".to_string() };
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for (route, is_form, vulnerable) in [
        ("/query-vulnerable", false, true), ("/query-fixed", false, false),
        ("/form-vulnerable", true, true), ("/form-fixed", true, false),
    ] {
        let body = b"item=first&item=second";
        let raw_request = if is_form {
            [format!("POST {route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n", body.len()).into_bytes(), body.to_vec()].concat()
        } else {
            format!("GET {route}?q=first&q=second HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n").into_bytes()
        };
        let baseline = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        assert_eq!(baseline.exchange.status_code, Some(200));
        let scan = spidertron_proxy::scanner::run_active_scan_with_limits(
            store.clone(), ctx.events.clone(), ActiveScanRequest {
                project_id: project_id.clone(), exchange_id: baseline.exchange.id.clone(),
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
                allow_state_changing: is_form,
            }, 6, None, None,
        ).await.unwrap();
        assert_eq!(scan.probes_sent, 6, "{route}");
        assert_eq!(scan.check_coverage.len(), 6, "{route}");
        assert!(!scan.incomplete, "{route}");
        assert_eq!(scan.findings.len(), usize::from(vulnerable), "{route}");
        let prefix = if is_form { "form:item" } else { "query:q" };
        for (index, coverage) in scan.check_coverage.iter().enumerate() {
            let suffix = if index < 3 { "#1" } else { "#2" };
            assert_eq!(coverage.insertion_point, format!("{prefix}{suffix}"));
            assert_eq!(coverage.status, CheckCoverageStatus::Completed);
            assert_eq!(coverage.baseline_exchange_id, baseline.exchange.id);
            let probe = store.get_exchange(&project_id, &coverage.probe_exchange_ids[0]).unwrap().unwrap();
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(baseline.exchange.id.as_str()));
            assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
            let text = String::from_utf8_lossy(&probe.req_raw);
            if is_form {
                let (_, offset, _) = spidertron_core::http::find_header_end(&probe.req_raw).unwrap();
                let parsed = spidertron_core::http::parse_raw_request(&probe.req_raw).unwrap();
                assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap().parse::<usize>().unwrap(), probe.req_raw.len() - offset);
                if index < 3 { assert!(text.contains("&item=second"), "{text}"); }
                else { assert!(text.contains("item=first&item="), "{text}"); }
            } else if index < 3 {
                assert!(text.contains("&q=second HTTP/1.1"), "{text}");
            } else {
                assert!(text.contains("?q=first&q="), "{text}");
            }
        }
        assert_eq!(scan.check_coverage[0].finding_ids.len(), 0, "{route}");
        assert_eq!(scan.check_coverage[3].finding_ids.len(), usize::from(vulnerable), "{route}");
    }
    target.abort();
}

#[tokio::test]
async fn recorded_json_post_strings_require_opt_in_and_keep_sibling_bytes() {
    use std::sync::Mutex;

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let observed = Arc::clone(&received);
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let observed = Arc::clone(&observed);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let route = String::from_utf8_lossy(&raw).lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                let (_, offset, _) = spidertron_core::http::find_header_end(&raw).unwrap();
                let json: serde_json::Value = serde_json::from_slice(&raw[offset..]).unwrap();
                let name = json["item"]["name"].as_str().unwrap_or("");
                let (extra_header, body) = if route == "/json-vulnerable" && name.starts_with("spdr_ref_") {
                    ("", format!("<html>{name}</html>"))
                } else if route == "/json-vulnerable" && name.contains('\'') {
                    ("", "SQLSTATE[42000] database syntax error".to_string())
                } else if route == "/json-vulnerable" && name.contains("\r\n") {
                    ("X-Spidertron-Probe: 1\r\n", "<html>ready</html>".to_string())
                } else {
                    ("", "<html>ready</html>".to_string())
                };
                observed.lock().unwrap().push(raw);
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{extra_header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for (route, expected_findings) in [("/json-vulnerable", 3), ("/json-fixed", 0)] {
        let body = br#" {"item": {"name":"seed", "keep":"unchanged"}, "flag":true} "#;
        let raw_request = format!("POST {route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n", body.len())
            .into_bytes().into_iter().chain(body.iter().copied()).collect();
        let baseline = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        assert_eq!(baseline.exchange.status_code, Some(200));
        let request = ActiveScanRequest {
            project_id: project_id.clone(), exchange_id: baseline.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
            allow_state_changing: false,
        };
        let before = received.lock().unwrap().len();
        assert!(run_active_scan(store.clone(), ctx.events.clone(), request.clone()).await
            .unwrap_err().contains("explicit allow_state_changing"));
        assert_eq!(received.lock().unwrap().len(), before);
        let scan = spidertron_proxy::scanner::run_active_scan_with_limits(
            store.clone(), ctx.events.clone(), ActiveScanRequest { allow_state_changing: true, ..request },
            3, None, None,
        ).await.unwrap();
        assert_eq!(scan.probes_sent, 3);
        assert_eq!(scan.findings.len(), expected_findings, "{route}: {:?}", scan.findings);
        assert_eq!(scan.check_coverage.len(), 6);
        assert!(scan.incomplete);
        for coverage in &scan.check_coverage[..3] {
            assert!(coverage.insertion_point.starts_with("json:/item/name@"));
            assert_eq!(coverage.status, CheckCoverageStatus::Completed);
            assert_eq!(coverage.baseline_exchange_id, baseline.exchange.id);
            let probe = store.get_exchange(&project_id, &coverage.probe_exchange_ids[0]).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(baseline.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
            assert!(probe.req_raw.starts_with(format!("POST {route} HTTP/1.1\r\n").as_bytes()));
            assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
            let parsed = spidertron_core::http::parse_raw_request(&probe.req_raw).unwrap();
            let (_, offset, _) = spidertron_core::http::find_header_end(&probe.req_raw).unwrap();
            assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap().parse::<usize>().unwrap(), probe.req_raw.len() - offset);
            let json: serde_json::Value = serde_json::from_slice(&probe.req_raw[offset..]).unwrap();
            assert_eq!(json["item"]["keep"], "unchanged");
            assert_eq!(json["flag"], true);
        }
        assert_eq!(received.lock().unwrap().len(), before + 3);
    }
    target.abort();
}

#[tokio::test]
async fn extended_template_expression_probes_opted_in_recorded_post_forms() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;
    use std::sync::Mutex;

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let observed = Arc::clone(&received);
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let observed = Arc::clone(&observed);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let route = String::from_utf8_lossy(&raw).lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                let (_, offset, _) = spidertron_core::http::find_header_end(&raw).unwrap();
                let body = &raw[offset..];
                let item = body.split(|byte| *byte == b'&').find_map(|part|
                    part.strip_prefix(b"item=")).unwrap_or_default();
                let item = String::from_utf8_lossy(item);
                let rendered = item.split_once("%7B%7B")
                    .and_then(|(prefix, rest)| rest.split_once("%7D%7D")
                        .map(|(expression, suffix)| (prefix, expression, suffix)))
                    .and_then(|(prefix, expression, suffix)| expression.split_once("%2A")
                        .and_then(|(left, right)| Some((prefix, left.parse::<u32>().ok()? * right.parse::<u32>().ok()?, suffix))))
                    .map(|(prefix, product, suffix)| format!("{prefix}{product}{suffix}"));
                let response_body = if route == "/vulnerable" {
                    rendered.unwrap_or_else(|| "ready".into())
                } else if route == "/echo" { item.to_string() }
                else { "ready".into() };
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}", response_body.len());
                observed.lock().unwrap().push(raw);
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for route in ["/vulnerable", "/fixed", "/echo"] {
        let body = b"item=seed&keep=%ff+raw";
        let raw_request = format!("POST {route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n", body.len()).into_bytes()
            .into_iter().chain(body.iter().copied()).collect();
        let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        let request = ActiveScanRequest { project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())), allow_state_changing: false };
        let before = received.lock().unwrap().len();
        assert!(run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), request.clone(),
            15, None, None).await.unwrap_err().contains("explicit allow_state_changing"));
        assert_eq!(received.lock().unwrap().len(), before);
        let opted_in = ActiveScanRequest { allow_state_changing: true, ..request };
        let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), opted_in.clone(),
            15, None, None).await.unwrap();
        assert_eq!(scan.probes_sent, 14, "{route}: {:?}", scan.skipped_checks);
        assert!(!scan.incomplete, "{route}: {:?}", scan.skipped_checks);
        let check = scan.check_coverage.iter().find(|check|
            check.check_id == "active.template_arithmetic_expression").unwrap();
        assert_eq!(check.insertion_point, "form:item");
        assert_eq!(check.status, CheckCoverageStatus::Completed);
        assert_eq!(check.probe_exchange_ids.len(), 2);
        assert_eq!(check.finding_ids.len(), usize::from(route == "/vulnerable"));
        for id in &check.probe_exchange_ids {
            let probe = store.get_exchange(&project_id, id).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
            assert!(probe.req_raw.starts_with(format!("POST {route} HTTP/1.1\r\n").as_bytes()));
            assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
            assert!(probe.req_raw.windows(b"&keep=%ff+raw".len())
                .any(|part| part == b"&keep=%ff+raw"));
            let parsed = spidertron_core::http::parse_raw_request(&probe.req_raw).unwrap();
            let (_, offset, _) = spidertron_core::http::find_header_end(&probe.req_raw).unwrap();
            assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap()
                .parse::<usize>().unwrap(), probe.req_raw.len() - offset);
        }
        if route == "/vulnerable" {
            let finding = scan.findings.iter().find(|finding|
                finding.rule_id == "active.template_arithmetic_expression").unwrap();
            assert!(finding.description.contains("form parameter `item`"));
            assert!(finding.evidence.contains(&base.exchange.id));
            assert!(!finding.evidence.contains("keep=%ff+raw"));
            let partial = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), opted_in,
                7, None, None).await.unwrap();
            let skipped = partial.check_coverage.iter().find(|check|
                check.check_id == "active.template_arithmetic_expression").unwrap();
            assert_eq!(skipped.status, CheckCoverageStatus::Skipped);
            assert!(skipped.reason.as_deref().unwrap().contains("budget"));
            assert!(partial.incomplete);
        }
    }
    target.abort();
}

#[tokio::test]
async fn extended_template_expression_probes_opted_in_recorded_json_strings() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;
    use std::sync::Mutex;

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let observed = Arc::clone(&received);
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let observed = Arc::clone(&observed);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let route = String::from_utf8_lossy(&raw).lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                let (_, offset, _) = spidertron_core::http::find_header_end(&raw).unwrap();
                let json: serde_json::Value = serde_json::from_slice(&raw[offset..]).unwrap();
                let name = json["item"]["name"].as_str().unwrap_or("");
                let rendered = name.split_once("{{")
                    .and_then(|(prefix, rest)| rest.split_once("}}")
                        .map(|(expression, suffix)| (prefix, expression, suffix)))
                    .and_then(|(prefix, expression, suffix)| expression.split_once('*')
                        .and_then(|(left, right)| Some(format!("{prefix}{}{suffix}",
                            left.parse::<u32>().ok()? * right.parse::<u32>().ok()?))));
                let result = if route == "/json-vulnerable" {
                    rendered.unwrap_or_else(|| "ready".into())
                } else if route == "/json-echo" { name.to_string() }
                else { "ready".into() };
                let body = serde_json::json!({"rendered": result}).to_string();
                observed.lock().unwrap().push(raw);
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for route in ["/json-vulnerable", "/json-fixed", "/json-echo"] {
        let body = br#" {"item":{"name":"seed","keep":9},"flag":true} "#;
        let raw_request = [format!("POST {route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n", body.len()).into_bytes(), body.to_vec()].concat();
        let baseline = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        assert_eq!(baseline.exchange.status_code, Some(200));
        let request = ActiveScanRequest {
            project_id: project_id.clone(), exchange_id: baseline.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
            allow_state_changing: false,
        };
        let before = received.lock().unwrap().len();
        assert!(run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), request.clone(),
            15, None, None).await.unwrap_err().contains("explicit allow_state_changing"));
        assert_eq!(received.lock().unwrap().len(), before);
        let opted_in = ActiveScanRequest { allow_state_changing: true, ..request };
        let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), opted_in.clone(),
            15, None, None).await.unwrap();
        assert_eq!(scan.probes_sent, 15, "{route}: {:?}", scan.skipped_checks);
        assert!(!scan.incomplete, "{route}: {:?}", scan.skipped_checks);
        let numeric = scan.check_coverage.iter().find(|check|
            check.check_id == "active.boolean_sqli_numeric").unwrap();
        assert_eq!(numeric.status, CheckCoverageStatus::Completed);
        assert!(numeric.insertion_point.starts_with("json_number:/item/keep@"));
        assert_eq!(numeric.probe_exchange_ids.len(), 4);
        assert!(numeric.finding_ids.is_empty());
        let check = scan.check_coverage.iter().find(|check|
            check.check_id == "active.template_arithmetic_expression").unwrap();
        assert!(check.insertion_point.starts_with("json:/item/name@"));
        assert_eq!(check.status, CheckCoverageStatus::Completed);
        assert_eq!(check.probe_exchange_ids.len(), 2);
        assert_eq!(check.finding_ids.len(), usize::from(route == "/json-vulnerable"));
        for id in &check.probe_exchange_ids {
            let probe = store.get_exchange(&project_id, id).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(baseline.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
            assert!(probe.req_raw.starts_with(format!("POST {route} HTTP/1.1\r\n").as_bytes()));
            assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
            let parsed = spidertron_core::http::parse_raw_request(&probe.req_raw).unwrap();
            let (_, offset, _) = spidertron_core::http::find_header_end(&probe.req_raw).unwrap();
            assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap()
                .parse::<usize>().unwrap(), probe.req_raw.len() - offset);
            let body_bytes = &probe.req_raw[offset..];
            assert!(body_bytes.starts_with(b" {\"item\":{\"name\":"));
            assert!(body_bytes.ends_with(b",\"keep\":9},\"flag\":true} "));
            let json: serde_json::Value = serde_json::from_slice(&probe.req_raw[offset..]).unwrap();
            assert_eq!(json["item"]["keep"], 9);
            assert_eq!(json["flag"], true);
            assert!(json["item"]["name"].as_str().unwrap().contains("{{"));
        }
        assert_eq!(received.lock().unwrap().len(), before + 15);
        if route == "/json-vulnerable" {
            let finding = scan.findings.iter().find(|finding|
                finding.rule_id == "active.template_arithmetic_expression").unwrap();
            assert!(finding.description.contains("json parameter `/item/name@"));
            assert!(finding.evidence.contains(&baseline.exchange.id));
            let partial = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), opted_in,
                4, None, None).await.unwrap();
            let skipped = partial.check_coverage.iter().find(|check|
                check.check_id == "active.template_arithmetic_expression").unwrap();
            assert_eq!(skipped.status, CheckCoverageStatus::Skipped);
            assert!(skipped.reason.as_deref().unwrap().contains("budget"));
            assert!(skipped.probe_exchange_ids.is_empty());
            assert!(partial.incomplete);
        }
    }
    target.abort();
}

#[tokio::test]
async fn extended_shell_arithmetic_distinguishes_output_from_reflection_and_fixed_targets() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;
    use std::sync::Mutex;

    fn decode(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'%' && index + 2 < bytes.len() {
                if let Ok(hex) = std::str::from_utf8(&bytes[index + 1..index + 3]) {
                    if let Ok(decoded) = u8::from_str_radix(hex, 16) {
                        out.push(decoded);
                        index += 3;
                        continue;
                    }
                }
            }
            out.push(if bytes[index] == b'+' { b' ' } else { bytes[index] });
            index += 1;
        }
        String::from_utf8(out).unwrap()
    }

    fn rendered_shell_output(value: &str) -> Option<String> {
        let (_, command) = value.split_once(";printf ")?;
        let (prefix, rest) = command.split_once("$((")?;
        let (expression, suffix) = rest.split_once("))")?;
        let (left, right) = expression.split_once('*')?;
        Some(format!("{prefix}{}{suffix}",
            left.parse::<u32>().ok()? * right.parse::<u32>().ok()?))
    }

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let seen = Arc::clone(&received);
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                let target_path = line.split_whitespace().nth(1).unwrap_or("/");
                let route = target_path.split('?').next().unwrap_or("/").to_string();
                let value = if route.starts_with("/json-") {
                    let (_, offset, _) = spidertron_core::http::find_header_end(&raw).unwrap();
                    let json: serde_json::Value = serde_json::from_slice(&raw[offset..]).unwrap();
                    json["job"]["cmd"].as_str().unwrap_or("").to_string()
                } else if route.starts_with("/form-") {
                    let (_, offset, _) = spidertron_core::http::find_header_end(&raw).unwrap();
                    let body = std::str::from_utf8(&raw[offset..]).unwrap();
                    decode(body.split('&').find_map(|part| part.strip_prefix("cmd=")).unwrap_or(""))
                } else {
                    decode(target_path.split('?').nth(1).unwrap_or("").split('&')
                        .find_map(|part| part.strip_prefix("cmd=")).unwrap_or(""))
                };
                let rendered = rendered_shell_output(&value);
                let is_probe = rendered.is_some();
                let body = if route.ends_with("vulnerable") || route.ends_with("status")
                    || route.ends_with("type") {
                    rendered.unwrap_or_else(|| "ready".into())
                } else if route.ends_with("echo") { value }
                else { "ready".into() };
                let status = if route.ends_with("status") && is_probe { "403 Forbidden" }
                    else { "200 OK" };
                let content_type = if route.ends_with("type") && is_probe { "application/json" }
                    else { "text/plain" };
                seen.lock().unwrap().push(raw);
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for kind in ["get", "form", "json"] {
        for route in ["vulnerable", "fixed", "echo", "status", "type"] {
            let path = format!("/{kind}-{route}");
            let raw_request = if kind == "get" {
                format!("GET {path}?cmd=echo%20ready HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n").into_bytes()
            } else {
                let (content_type, body): (&str, Vec<u8>) = if kind == "json" {
                    ("application/json", br#" {"job":{"cmd":"echo ready","keep":"yes"},"flag":true} "#.to_vec())
                } else {
                    ("application/x-www-form-urlencoded", b"cmd=echo%20ready&keep=yes".to_vec())
                };
                [format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n", body.len()).into_bytes(), body].concat()
            };
            let baseline = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
                project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
                use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
                attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
                parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
                protocol: Default::default(), raw_h2_headers: None, session_id: None,
                protected_fields: Vec::new(),
            }).await;
            assert_eq!(baseline.exchange.status_code, Some(200));
            let request = ActiveScanRequest {
                project_id: project_id.clone(), exchange_id: baseline.exchange.id.clone(),
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
                allow_state_changing: false,
            };
            let before = received.lock().unwrap().len();
            if kind != "get" {
                assert!(run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), request.clone(),
                    17, None, None).await.unwrap_err().contains("explicit allow_state_changing"));
                assert_eq!(received.lock().unwrap().len(), before);
            }
            let opted_in = ActiveScanRequest { allow_state_changing: kind != "get", ..request };
            let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), opted_in.clone(),
                17, None, None).await.unwrap();
            let expected = if kind == "get" { 13 } else { 16 };
            assert_eq!(scan.probes_sent, expected, "{path}: {:?}", scan.skipped_checks);
            assert!(!scan.incomplete, "{path}: {:?}", scan.skipped_checks);
            let check = scan.check_coverage.iter().find(|check|
                check.check_id == "active.posix_shell_arithmetic_output").unwrap();
            assert_eq!(check.status, CheckCoverageStatus::Completed);
            assert_eq!(check.probe_exchange_ids.len(), 2);
            assert_eq!(check.finding_ids.len(), usize::from(route == "vulnerable"));
            assert!(check.insertion_point.starts_with(match kind {
                "get" => "query:cmd", "form" => "form:cmd", _ => "json:/job/cmd@",
            }));
            for id in &check.probe_exchange_ids {
                let probe = store.get_exchange(&project_id, id).unwrap().unwrap();
                assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(baseline.exchange.id.as_str()));
                assert_eq!(probe.summary.source, TrafficSource::Scanner);
                assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                    .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
                if kind != "get" {
                    let parsed = spidertron_core::http::parse_raw_request(&probe.req_raw).unwrap();
                    let (_, offset, _) = spidertron_core::http::find_header_end(&probe.req_raw).unwrap();
                    assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap()
                        .parse::<usize>().unwrap(), probe.req_raw.len() - offset);
                    if kind == "json" {
                        let json: serde_json::Value = serde_json::from_slice(&probe.req_raw[offset..]).unwrap();
                        assert_eq!(json["job"]["keep"], "yes");
                        assert_eq!(json["flag"], true);
                        assert!(json["job"]["cmd"].as_str().unwrap().contains(";printf "));
                    } else {
                        assert!(probe.req_raw[offset..].ends_with(b"&keep=yes"));
                        assert!(probe.req_raw[offset..].windows(b"%3Bprintf%20".len())
                            .any(|part| part == b"%3Bprintf%20"));
                    }
                }
            }
            if route == "vulnerable" {
                let finding = scan.findings.iter().find(|finding|
                    finding.rule_id == "active.posix_shell_arithmetic_output").unwrap();
                assert_eq!(finding.confidence, "medium");
                assert!(finding.evidence.contains(&baseline.exchange.id));
                assert!(check.probe_exchange_ids.iter().all(|id| finding.evidence.contains(id)));
                let limited = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), opted_in,
                    expected - 1, None, None).await.unwrap();
                let skipped = limited.check_coverage.iter().find(|check|
                    check.check_id == "active.posix_shell_arithmetic_output").unwrap();
                assert_eq!(skipped.status, CheckCoverageStatus::Skipped);
                assert!(skipped.reason.as_deref().unwrap().contains("budget"));
                assert!(skipped.probe_exchange_ids.is_empty());
                assert!(limited.incomplete);
            }
        }
    }
    target.abort();
}

#[tokio::test]
async fn extended_boolean_sql_audits_opted_in_recorded_post_form_and_json_values() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;
    use std::sync::Mutex;

    fn decode_form_value(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'%' && index + 2 < bytes.len() {
                if let Ok(hex) = std::str::from_utf8(&bytes[index + 1..index + 3]) {
                    if let Ok(decoded) = u8::from_str_radix(hex, 16) {
                        out.push(decoded);
                        index += 3;
                        continue;
                    }
                }
            }
            out.push(if bytes[index] == b'+' { b' ' } else { bytes[index] });
            index += 1;
        }
        String::from_utf8(out).unwrap()
    }

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let seen = Arc::clone(&received);
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let route = String::from_utf8_lossy(&raw).lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                let (_, offset, _) = spidertron_core::http::find_header_end(&raw).unwrap();
                let input = if route.starts_with("/json-") {
                    let json: serde_json::Value = serde_json::from_slice(&raw[offset..]).unwrap();
                    json["item"].as_str().unwrap_or("").to_string()
                } else {
                    let body = std::str::from_utf8(&raw[offset..]).unwrap();
                    decode_form_value(body.split('&').filter_map(|part|
                        part.strip_prefix("item=")).find(|value| !value.is_empty()).unwrap_or(""))
                };
                let conn = rusqlite::Connection::open_in_memory().unwrap();
                conn.execute_batch("CREATE TABLE items(name TEXT); INSERT INTO items VALUES ('alpha');").unwrap();
                let selected = if route.ends_with("fixed") {
                    conn.query_row("SELECT name FROM items WHERE name = ?1", [&input],
                        |row| row.get::<_, String>(0)).unwrap_or_else(|_| "none".into())
                } else {
                    let query = format!("SELECT name FROM items WHERE name = '{input}'");
                    conn.query_row(&query, [], |row| row.get::<_, String>(0))
                        .unwrap_or_else(|_| "none".into())
                };
                let body = if route.ends_with("echo") { input } else { selected };
                seen.lock().unwrap().push(raw);
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for kind in ["form", "form-duplicate", "json"] {
        for route in ["vuln", "fixed", "echo"] {
            let path = format!("/{kind}-{route}");
            let (content_type, body): (&str, Vec<u8>) = if kind == "json" {
                ("application/problem+json", br#" {"item":"alpha","keep":"still","flag":true} "#.to_vec())
            } else {
                ("application/x-www-form-urlencoded", if kind == "form-duplicate" {
                    b"item=&item=alpha".to_vec()
                } else { b"item=alpha&keep=still".to_vec() })
            };
            let raw_request = [format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n", body.len()).into_bytes(), body].concat();
            let baseline = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
                project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
                use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
                attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
                parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
                protocol: Default::default(), raw_h2_headers: None, session_id: None,
                protected_fields: Vec::new(),
            }).await;
            assert_eq!(baseline.exchange.status_code, Some(200));
            let request = ActiveScanRequest {
                project_id: project_id.clone(), exchange_id: baseline.exchange.id.clone(),
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
                allow_state_changing: false,
            };
            let before = received.lock().unwrap().len();
            assert!(run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), request.clone(),
                15, None, None).await.unwrap_err().contains("explicit allow_state_changing"));
            assert_eq!(received.lock().unwrap().len(), before);
            let opted_in = ActiveScanRequest { allow_state_changing: true, ..request };
            let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), opted_in.clone(),
                15, None, None).await.unwrap();
            assert_eq!(scan.probes_sent, 14, "{path}: {:?}", scan.skipped_checks);
            assert!(!scan.incomplete, "{path}: {:?}", scan.skipped_checks);
            let check = scan.check_coverage.iter().find(|check|
                check.check_id == "active.boolean_sqli_string").unwrap();
            assert_eq!(check.status, CheckCoverageStatus::Completed);
            assert!(check.insertion_point.starts_with(if kind == "json" { "json:/item@" } else { "form:item" }));
            assert_eq!(check.probe_exchange_ids.len(), 4);
            assert_eq!(check.finding_ids.len(), usize::from(route == "vuln"));
            for id in &check.probe_exchange_ids {
                let probe = store.get_exchange(&project_id, id).unwrap().unwrap();
                assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(baseline.exchange.id.as_str()));
                assert_eq!(probe.summary.source, TrafficSource::Scanner);
                assert!(probe.req_raw.starts_with(format!("POST {path} HTTP/1.1\r\n").as_bytes()));
                assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                    .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
                let parsed = spidertron_core::http::parse_raw_request(&probe.req_raw).unwrap();
                let (_, offset, _) = spidertron_core::http::find_header_end(&probe.req_raw).unwrap();
                assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap()
                    .parse::<usize>().unwrap(), probe.req_raw.len() - offset);
                if kind == "json" {
                    let bytes = &probe.req_raw[offset..];
                    assert!(bytes.starts_with(b" {\"item\":"));
                    assert!(bytes.ends_with(b",\"keep\":\"still\",\"flag\":true} "));
                    let json: serde_json::Value = serde_json::from_slice(bytes).unwrap();
                    assert!(json["item"].as_str().unwrap().contains("' AND '"));
                } else {
                    assert!(probe.req_raw[offset..].windows(b"%27%20AND%20".len())
                        .any(|part| part == b"%27%20AND%20"));
                    if kind == "form-duplicate" {
                        assert!(probe.req_raw[offset..].starts_with(b"item=&item=alpha%27"));
                    } else {
                        assert!(probe.req_raw[offset..].ends_with(b"&keep=still"));
                    }
                }
            }
            assert_eq!(received.lock().unwrap().len(), before + 14);
            if route == "vuln" {
                let finding = scan.findings.iter().find(|finding|
                    finding.rule_id == "active.boolean_sqli_string").unwrap();
                assert!(finding.evidence.contains(&baseline.exchange.id));
                assert!(check.probe_exchange_ids.iter().all(|id| finding.evidence.contains(id)));
                let partial = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), opted_in,
                    7, None, None).await.unwrap();
                let skipped = partial.check_coverage.iter().find(|check|
                    check.check_id == "active.boolean_sqli_string").unwrap();
                assert_eq!(skipped.status, CheckCoverageStatus::Skipped);
                assert!(skipped.reason.as_deref().unwrap().contains("budget"));
                assert!(skipped.probe_exchange_ids.is_empty());
                assert!(partial.incomplete);
            }
        }
    }
    target.abort();
}

#[tokio::test]
async fn extended_audit_confirms_stable_boolean_sql_differentials_on_real_sqlite() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn decode_query(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(decoded) = u8::from_str_radix(hex, 16) {
                        out.push(decoded);
                        i += 3;
                        continue;
                    }
                }
            }
            out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
            i += 1;
        }
        String::from_utf8(out).unwrap()
    }

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let noise = Arc::new(AtomicUsize::new(0));
    let server_noise = Arc::clone(&noise);
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let noise = Arc::clone(&server_noise);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                let url = line.split_whitespace().nth(1).unwrap_or("/");
                let route = url.split('?').next().unwrap_or("/");
                let input = url.split_once("q=").map(|(_, rest)| rest.split('&').next().unwrap_or(""))
                    .map(decode_query).unwrap_or_default();
                let body = {
                    let conn = rusqlite::Connection::open_in_memory().unwrap();
                    conn.execute_batch("CREATE TABLE items(name TEXT); INSERT INTO items VALUES ('alpha');").unwrap();
                    let selected = if route == "/fixed" {
                        conn.query_row("SELECT name FROM items WHERE name = ?1", [&input],
                            |row| row.get::<_, String>(0)).unwrap_or_else(|_| "none".into())
                    } else {
                        let query = format!("SELECT name FROM items WHERE name = '{input}'");
                        conn.query_row(&query, [], |row| row.get::<_, String>(0))
                            .unwrap_or_else(|_| "none".into())
                    };
                    match route {
                        "/echo" => input,
                        "/noisy" => format!("{selected}-{}", noise.fetch_add(1, Ordering::SeqCst)),
                        "/existing-error" => "SQLSTATE[42000] existing error".into(),
                        _ => selected,
                    }
                };
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for route in ["/vuln", "/fixed", "/echo", "/noisy", "/existing-error"] {
        let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false,
            raw_request: format!("GET {route}?q=alpha HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").into_bytes(),
            auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        assert_eq!(base.exchange.status_code, Some(200));
        let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
            ActiveScanRequest { project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())), allow_state_changing: false },
            11, None, None).await.unwrap();
        assert_eq!(scan.probes_sent, 11, "{route}");
        assert_eq!(scan.check_coverage.len(), 12, "{route}");
        let boolean = scan.check_coverage.iter().find(|coverage| coverage.check_id == "active.boolean_sqli_string").unwrap();
        assert_eq!(boolean.status, CheckCoverageStatus::Completed, "{route}");
        assert_eq!(boolean.insertion_point, "query:q");
        assert_eq!(boolean.probe_exchange_ids.len(), 4, "{route}");
        assert_eq!(boolean.finding_ids.len(), usize::from(route == "/vuln"));
        for probe_id in &boolean.probe_exchange_ids {
            let probe = store.get_exchange(&project_id, probe_id).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
        }
        assert!(!scan.incomplete, "{route}");
        assert!(scan.skipped_checks.iter().any(|reason| reason.contains("no valued path-like GET query or opted-in validated POST form/JSON string parameter")), "{route}: {:?}", scan.skipped_checks);
        let boolean_findings: Vec<_> = scan.findings.iter()
            .filter(|finding| finding.rule_id == "active.boolean_sqli_string").collect();
        assert_eq!(boolean_findings.len(), usize::from(route == "/vuln"), "{route}: {:?}", scan.findings);
        if let Some(finding) = boolean_findings.first() {
            assert_eq!(finding.confidence, "medium");
            assert!(finding.evidence.contains(&base.exchange.id));
            let probe = store.get_exchange(&project_id, finding.exchange_id.as_ref().unwrap()).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
        }
        if route == "/vuln" {
            let partial = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                ActiveScanRequest { project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
                    attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())), allow_state_changing: false },
                6, None, None).await.unwrap();
            assert_eq!(partial.probes_sent, 5);
            assert_eq!(partial.check_coverage.len(), 12);
            let boolean = partial.check_coverage.iter().find(|coverage| coverage.check_id == "active.boolean_sqli_string").unwrap();
            assert_eq!(boolean.status, CheckCoverageStatus::Skipped);
            assert!(boolean.reason.as_deref().unwrap().contains("budget"));
            assert!(boolean.probe_exchange_ids.is_empty());
            assert!(partial.incomplete);
            assert!(partial.findings.iter().all(|finding| finding.rule_id != "active.boolean_sqli_string"));
            assert!(partial.skipped_checks.iter().any(|reason| reason.contains("budget")));
        }
    }
    target.abort();
}

#[tokio::test]
async fn extended_windows_traversal_check_distinguishes_file_read_from_controls() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;

    const WIN_INI: &str = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n";
    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                let url = line.split_whitespace().nth(1).unwrap_or("/");
                let route = url.split('?').next().unwrap_or("/");
                let lower = url.to_ascii_lowercase();
                let traversal = lower.contains("%2e%2e%5c");
                let win_ini = lower.contains("windows%5cwin.ini");
                let (status, body) = match route {
                    "/vulnerable" if traversal && win_ini => (200, WIN_INI),
                    "/protected" if traversal => (403, "denied"),
                    "/static" => (200, WIN_INI),
                    _ => (200, "readme contents"),
                };
                let response = format!(
                    "HTTP/1.1 {status} Result\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len(),
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();
    for route in ["/vulnerable", "/protected", "/static"] {
        let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false,
            raw_request: format!("GET {route}?file=readme.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n").into_bytes(),
            auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        let request = ActiveScanRequest { project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())), allow_state_changing: false };
        let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), request.clone(),
            38, None, None).await.unwrap();
        let check = scan.check_coverage.iter()
            .find(|check| check.check_id == "active.windows_path_traversal_read").unwrap();
        assert_eq!(check.status, CheckCoverageStatus::Completed, "{route}");
        assert_eq!(check.insertion_point, "query:file");
        assert_eq!(check.probe_exchange_ids.len(), 2);
        assert_eq!(check.finding_ids.len(), usize::from(route == "/vulnerable"), "{route}");
        for id in &check.probe_exchange_ids {
            let probe = store.get_exchange(&project_id, id).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
            assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
        }
        if route == "/vulnerable" {
            let finding = scan.findings.iter().find(|finding| finding.rule_id == check.check_id).unwrap();
            assert!(finding.evidence.contains(&base.exchange.id));
            assert!(finding.evidence.contains(&check.probe_exchange_ids[0]));
            assert!(finding.evidence.contains(&check.probe_exchange_ids[1]));
            assert!(!finding.evidence.contains("[fonts]"));
            let limited = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), request,
                14, None, None).await.unwrap();
            let skipped = limited.check_coverage.iter()
                .find(|entry| entry.check_id == "active.windows_path_traversal_read").unwrap();
            assert_eq!(skipped.status, CheckCoverageStatus::Skipped);
            assert!(limited.incomplete);
        }
    }
    target.abort();
}

#[tokio::test]
async fn extended_unix_traversal_check_distinguishes_file_read_from_protected_and_static_targets() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";
    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                let url = line.split_whitespace().nth(1).unwrap_or("/");
                let route = url.split('?').next().unwrap_or("/");
                let lower = url.to_ascii_lowercase();
                let traversal = lower.contains("%2e%2e%2f");
                let passwd = lower.contains("etc%2fpasswd");
                let (status, body) = match route {
                    "/vulnerable" if traversal && passwd => (200, PASSWD),
                    "/protected" if traversal => (403, "denied"),
                    "/inaccessible" if traversal => (404, "missing"),
                    "/static" => (200, PASSWD),
                    _ => (200, "readme contents"),
                };
                let response = format!(
                    "HTTP/1.1 {status} Result\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len(),
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for route in ["/vulnerable", "/protected", "/inaccessible", "/static"] {
        let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false,
            raw_request: format!("GET {route}?file=readme.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").into_bytes(),
            auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        assert_eq!(base.exchange.status_code, Some(200));
        let request = ActiveScanRequest { project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())), allow_state_changing: false };
        let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), request.clone(),
            15, None, None).await.unwrap();
        assert_eq!(scan.probes_sent, 15, "{route}");
        assert_eq!(scan.check_registry_version, ACTIVE_CHECK_REGISTRY_VERSION);
        assert_eq!(scan.check_coverage.len(), 12, "{route}");
        assert!(!scan.incomplete, "{route}: {:?}", scan.skipped_checks);
        let path_check = scan.check_coverage.iter()
            .find(|check| check.check_id == "active.unix_path_traversal_read").unwrap();
        assert_eq!(path_check.status, CheckCoverageStatus::Completed, "{route}");
        assert_eq!(path_check.insertion_point, "query:file");
        assert_eq!(path_check.probe_exchange_ids.len(), 2);
        assert_eq!(path_check.finding_ids.len(), usize::from(route == "/vulnerable"), "{route}");
        for probe_id in &path_check.probe_exchange_ids {
            let probe = store.get_exchange(&project_id, probe_id).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
        }
        let found: Vec<_> = scan.findings.iter().filter(|finding|
            finding.rule_id == "active.unix_path_traversal_read").collect();
        assert_eq!(found.len(), usize::from(route == "/vulnerable"), "{route}");
        if let Some(finding) = found.first() {
            assert_eq!(finding.confidence, "medium");
            assert!(finding.evidence.contains(&base.exchange.id));
            assert!(finding.evidence.contains(&path_check.probe_exchange_ids[0]));
            assert!(finding.evidence.contains(&path_check.probe_exchange_ids[1]));
            assert!(!finding.evidence.contains("root:x:"));
        }
        if route == "/vulnerable" {
            let limited = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), request,
                8, None, None).await.unwrap();
            assert_eq!(limited.probes_sent, 7);
            assert!(limited.incomplete);
            let path_check = limited.check_coverage.iter()
                .find(|check| check.check_id == "active.unix_path_traversal_read").unwrap();
            assert_eq!(path_check.status, CheckCoverageStatus::Skipped);
            assert!(path_check.reason.as_deref().unwrap().contains("budget"));
            assert!(path_check.probe_exchange_ids.is_empty());
            assert!(limited.findings.iter().all(|finding| finding.rule_id != "active.unix_path_traversal_read"));
        }
    }
    let repeated = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
        project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
        use_tls: false,
        raw_request: format!("GET /vulnerable?file=&file=readme.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n").into_bytes(),
        auto_content_length: false, source: TrafficSource::Replay,
        attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
        parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
        protocol: Default::default(), raw_h2_headers: None, session_id: None,
        protected_fields: Vec::new(),
    }).await;
    let repeated_scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
        ActiveScanRequest { project_id: project_id.clone(), exchange_id: repeated.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id)),
            allow_state_changing: false }, 12, None, None).await.unwrap();
    let repeated_check = repeated_scan.check_coverage.iter()
        .find(|check| check.check_id == "active.unix_path_traversal_read").unwrap();
    assert_eq!(repeated_check.insertion_point, "query:file#2");
    assert_eq!(repeated_check.probe_exchange_ids.len(), 2);
    assert_eq!(repeated_check.finding_ids.len(), 1);
    for id in &repeated_check.probe_exchange_ids {
        let probe = store.get_exchange(&project_id, id).unwrap().unwrap();
        assert!(probe.req_raw.windows(b"?file=&file=".len()).any(|part| part == b"?file=&file="));
        assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
            .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
    }
    target.abort();
}

#[tokio::test]
async fn extended_unix_traversal_audits_opted_in_form_and_json_values() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;
    use std::sync::Mutex;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";
    const WIN_INI: &str = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n";
    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let captured = Arc::clone(&seen);
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let captured = Arc::clone(&captured);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let route = String::from_utf8_lossy(&raw).lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/").to_string();
                let (_, offset, _) = spidertron_core::http::find_header_end(&raw).unwrap();
                let input = if route.starts_with("/json-") {
                    let json: serde_json::Value = serde_json::from_slice(&raw[offset..]).unwrap();
                    json["item"]["file"].as_str().unwrap_or("").to_string()
                } else {
                    String::from_utf8_lossy(&raw[offset..]).split('&')
                        .find_map(|part| part.strip_prefix("file=")).unwrap_or("").to_string()
                };
                let lower = input.to_ascii_lowercase();
                let traversal = lower.contains("%2e%2e%2f") || lower.contains("../");
                let passwd = lower.contains("etc%2fpasswd") || lower.contains("etc/passwd");
                let windows_traversal = lower.contains("%2e%2e%5c") || lower.contains("..\\");
                let win_ini = lower.contains("windows%5cwin.ini") || lower.contains("windows\\win.ini");
                let (status, body) = if route.ends_with("-vulnerable") && traversal && passwd {
                    (200, PASSWD)
                } else if route.ends_with("-vulnerable") && windows_traversal && win_ini {
                    (200, WIN_INI)
                } else if route.ends_with("-protected") && (traversal || windows_traversal) {
                    (403, "denied")
                } else if route.ends_with("-static") {
                    (200, PASSWD)
                } else { (200, "readme contents") };
                captured.lock().unwrap().push(raw);
                let response = format!("HTTP/1.1 {status} Result\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for kind in ["form", "json"] {
        for route in ["vulnerable", "protected", "static"] {
            let path = format!("/{kind}-{route}");
            let (content_type, body): (&str, Vec<u8>) = if kind == "form" {
                ("application/x-www-form-urlencoded", b"file=readme.txt&keep=raw%ff".to_vec())
            } else {
                ("application/json", br#"{"item":{"file":"readme.txt","keep":"yes"},"flag":true}"#.to_vec())
            };
            let request_raw = [format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n", body.len()).into_bytes(), body].concat();
            let baseline = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
                project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
                use_tls: false, raw_request: request_raw, auto_content_length: false,
                source: TrafficSource::Replay,
                attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
                parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
                protocol: Default::default(), raw_h2_headers: None, session_id: None,
                protected_fields: Vec::new(),
            }).await;
            assert_eq!(baseline.exchange.status_code, Some(200));
            let scan_request = ActiveScanRequest {
                project_id: project_id.clone(), exchange_id: baseline.exchange.id.clone(),
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
                allow_state_changing: false,
            };
            let before = seen.lock().unwrap().len();
            assert!(run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                scan_request.clone(), 21, None, None).await.unwrap_err().contains("explicit allow_state_changing"));
            assert_eq!(seen.lock().unwrap().len(), before);
            let opted_in = ActiveScanRequest { allow_state_changing: true, ..scan_request };
            let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                opted_in.clone(), 21, None, None).await.unwrap();
            let check = scan.check_coverage.iter()
                .find(|check| check.check_id == "active.unix_path_traversal_read").unwrap();
            assert_eq!(check.status, CheckCoverageStatus::Completed, "{path}: {:?}", scan.skipped_checks);
            assert!(check.insertion_point.starts_with(if kind == "form" { "form:file" } else { "json:/item/file@" }));
            assert_eq!(check.probe_exchange_ids.len(), 2);
            assert_eq!(check.finding_ids.len(), usize::from(route == "vulnerable"));
            let windows = scan.check_coverage.iter()
                .find(|check| check.check_id == "active.windows_path_traversal_read").unwrap();
            assert_eq!(windows.status, CheckCoverageStatus::Completed, "{path}: {:?}", scan.skipped_checks);
            assert_eq!(windows.probe_exchange_ids.len(), 2);
            assert_eq!(windows.finding_ids.len(), usize::from(route == "vulnerable"));
            for id in &windows.probe_exchange_ids {
                let probe = store.get_exchange(&project_id, id).unwrap().unwrap();
                assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(baseline.exchange.id.as_str()));
                let parsed = spidertron_core::http::parse_raw_request(&probe.req_raw).unwrap();
                let (_, offset, _) = spidertron_core::http::find_header_end(&probe.req_raw).unwrap();
                assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap()
                    .parse::<usize>().unwrap(), probe.req_raw.len() - offset);
                assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                    .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
            }
            for id in &check.probe_exchange_ids {
                let probe = store.get_exchange(&project_id, id).unwrap().unwrap();
                assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(baseline.exchange.id.as_str()));
                assert_eq!(probe.summary.source, TrafficSource::Scanner);
                assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                    .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
                let parsed = spidertron_core::http::parse_raw_request(&probe.req_raw).unwrap();
                let (_, offset, _) = spidertron_core::http::find_header_end(&probe.req_raw).unwrap();
                assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap()
                    .parse::<usize>().unwrap(), probe.req_raw.len() - offset);
                if kind == "form" {
                    assert!(probe.req_raw[offset..].ends_with(b"&keep=raw%ff"));
                } else {
                    let json: serde_json::Value = serde_json::from_slice(&probe.req_raw[offset..]).unwrap();
                    assert_eq!(json["item"]["keep"], "yes");
                    assert_eq!(json["flag"], true);
                }
            }
            if route == "vulnerable" {
                let finding = scan.findings.iter().find(|finding| finding.rule_id == "active.unix_path_traversal_read").unwrap();
                assert!(finding.evidence.contains(&baseline.exchange.id));
                assert!(!finding.evidence.contains("root:x:"));
                let partial = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                    opted_in, 11, None, None).await.unwrap();
                let skipped = partial.check_coverage.iter()
                    .find(|check| check.check_id == "active.unix_path_traversal_read").unwrap();
                assert_eq!(skipped.status, CheckCoverageStatus::Skipped);
                assert!(skipped.reason.as_deref().unwrap().contains("budget"));
                assert!(partial.incomplete);
            }
        }
    }
    target.abort();
}

#[tokio::test]
async fn extended_cors_check_distinguishes_arbitrary_reflection_from_allowlists_and_invalid_headers() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_store = store.clone();
    let server_project = project_id.clone();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let server_store = server_store.clone();
            let server_project = server_project.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let request = String::from_utf8_lossy(&raw);
                let path = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");
                let route = path.split('?').next().unwrap_or("/");
                let origin = request.lines().filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("origin"))
                    .map(|(_, value)| value.trim()).unwrap_or("");
                if route == "/revoke" && !origin.is_empty() {
                    server_store.upsert_scope_rule(&ScopeRule {
                        id: new_id(), project_id: server_project,
                        rule_type: ScopeRuleType::Exclude, scheme: Some("http".into()),
                        host_pattern: "127.0.0.1".into(), port: Some(port),
                        path_pattern: None, is_regex: false, enabled: true, priority: 100,
                    }, "fixture").unwrap();
                }
                let headers = match route {
                    "/reflect" if !origin.is_empty() => format!("Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n"),
                    "/revoke" if !origin.is_empty() => format!("Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n"),
                    "/allowlist" if origin == "https://trusted.invalid" => format!("Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n"),
                    "/wildcard" => "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\n".into(),
                    "/wrong-case" if !origin.is_empty() => format!("Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: True\r\n"),
                    "/duplicate" if !origin.is_empty() => format!("Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n"),
                    "/denied" if !origin.is_empty() => format!("Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n"),
                    _ => String::new(),
                };
                let status = if route == "/denied" && !origin.is_empty() { 403 } else { 200 };
                let body = if status == 200 { "private view" } else { "denied" };
                let response = format!("HTTP/1.1 {status} Result\r\nContent-Type: text/html\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for route in ["/reflect", "/allowlist", "/wildcard", "/wrong-case", "/duplicate", "/denied"] {
        let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false,
            raw_request: format!("GET {route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: session=synthetic\r\nConnection: close\r\n\r\n").into_bytes(),
            auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        assert_eq!(base.exchange.status_code, Some(200));
        let request = ActiveScanRequest { project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())), allow_state_changing: false };
        if route == "/wildcard" {
            let passive = spidertron_proxy::scanner::run_passive_checks(store.clone(), ctx.events.clone(),
                &project_id, &base.exchange.id, Some(task_id.clone()));
            let wildcard = passive.iter().find(|finding|
                finding.rule_id == "passive.cors_wildcard_credentials").unwrap();
            assert_eq!(wildcard.severity, "info");
            assert!(wildcard.description.contains("Browsers reject credentialed reads"));
        }
        let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), request.clone(),
            11, None, None).await.unwrap();
        assert_eq!(scan.probes_sent, 5, "{route}");
        assert_eq!(scan.check_registry_version, ACTIVE_CHECK_REGISTRY_VERSION);
        assert_eq!(scan.check_coverage.len(), 12, "{route}");
        assert!(!scan.incomplete, "{route}: {:?}", scan.skipped_checks);
        let cors = scan.check_coverage.iter().find(|check|
            check.check_id == "active.cors_arbitrary_origin_credentials").unwrap();
        assert_eq!(cors.status, CheckCoverageStatus::Completed, "{route}");
        assert_eq!(cors.insertion_point, "header:Origin");
        assert_eq!(cors.probe_exchange_ids.len(), 2);
        assert_eq!(cors.finding_ids.len(), usize::from(route == "/reflect"), "{route}");
        let mut origins = Vec::new();
        for probe_id in &cors.probe_exchange_ids {
            let probe = store.get_exchange(&project_id, probe_id).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
            let text = String::from_utf8_lossy(&probe.req_raw);
            assert!(text.contains("Cookie: session=synthetic"));
            let origin = text.lines().find_map(|line| line.strip_prefix("Origin: ")).unwrap();
            origins.push(origin.to_string());
        }
        assert_ne!(origins[0], origins[1]);
        let found: Vec<_> = scan.findings.iter().filter(|finding|
            finding.rule_id == "active.cors_arbitrary_origin_credentials").collect();
        assert_eq!(found.len(), usize::from(route == "/reflect"), "{route}");
        if let Some(finding) = found.first() {
            assert_eq!(finding.confidence, "medium");
            assert!(finding.evidence.contains(&base.exchange.id));
            assert!(finding.evidence.contains(&cors.probe_exchange_ids[0]));
            assert!(finding.evidence.contains(&cors.probe_exchange_ids[1]));
            assert!(!finding.evidence.contains("session=synthetic"));
        }
        if route == "/reflect" {
            let limited = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), request,
                4, None, None).await.unwrap();
            assert_eq!(limited.probes_sent, 3);
            assert!(limited.incomplete);
            let cors = limited.check_coverage.iter().find(|check|
                check.check_id == "active.cors_arbitrary_origin_credentials").unwrap();
            assert_eq!(cors.status, CheckCoverageStatus::Skipped);
            assert!(cors.reason.as_deref().unwrap().contains("budget"));
            assert!(cors.probe_exchange_ids.is_empty());
        }
    }
    let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
        project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
        use_tls: false,
        raw_request: format!("GET /revoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").into_bytes(),
        auto_content_length: false, source: TrafficSource::Replay,
        attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
        parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
        protocol: Default::default(), raw_h2_headers: None, session_id: None,
        protected_fields: Vec::new(),
    }).await;
    let revoked = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
        ActiveScanRequest { project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id)), allow_state_changing: false },
        11, None, None).await.unwrap();
    assert_eq!(revoked.probes_sent, 4);
    assert!(revoked.incomplete);
    let cors = revoked.check_coverage.iter().find(|check|
        check.check_id == "active.cors_arbitrary_origin_credentials").unwrap();
    assert_eq!(cors.status, CheckCoverageStatus::Incomplete);
    assert_eq!(cors.probe_exchange_ids.len(), 1);
    assert!(cors.reason.as_deref().unwrap().contains("scope revoked"));
    assert!(cors.finding_ids.is_empty());
    target.abort();
}

#[tokio::test]
async fn extended_cors_audits_opted_in_recorded_post_forms_and_json() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;
    use std::sync::Mutex;

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let observed = Arc::clone(&seen);
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let observed = Arc::clone(&observed);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let request = String::from_utf8_lossy(&raw);
                let route = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("").to_string();
                let origin = request.lines().find_map(|line| line.strip_prefix("Origin: "));
                let headers = if let Some(origin) = origin {
                    if route.ends_with("-vuln") {
                        format!("Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n")
                    } else if route.ends_with("-allowlist") {
                        "Access-Control-Allow-Origin: https://trusted.invalid\r\nAccess-Control-Allow-Credentials: true\r\n".into()
                    } else if route.ends_with("-wildcard") {
                        "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\n".into()
                    } else if route.ends_with("-duplicate") {
                        format!("Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n")
                    } else { String::new() }
                } else { String::new() };
                observed.lock().unwrap().push(raw);
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{headers}Content-Length: 18\r\nConnection: close\r\n\r\n<html>ready</html>");
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for kind in ["form", "json"] {
        for route in ["vuln", "fixed", "allowlist", "wildcard", "duplicate"] {
            let path = format!("/{kind}-{route}");
            let body = if kind == "form" { "item=seed&keep=unchanged".to_string() }
                else { r#"{"item":"seed","keep":"unchanged"}"#.to_string() };
            let content_type = if kind == "form" { "application/x-www-form-urlencoded" } else { "application/json" };
            let raw_request = format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nCookie: synthetic=secret\r\nConnection: close\r\n\r\n{body}", body.len());
            let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
                project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
                use_tls: false, raw_request: raw_request.into_bytes(), auto_content_length: false,
                source: TrafficSource::Replay,
                attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
                parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
                protocol: Default::default(), raw_h2_headers: None, session_id: None,
                protected_fields: Vec::new(),
            }).await;
            assert_eq!(base.exchange.status_code, Some(200));
            let request = ActiveScanRequest { project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())), allow_state_changing: false };
            let before = seen.lock().unwrap().len();
            assert!(run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                request.clone(), 36, None, None).await.unwrap_err().contains("explicit allow_state_changing"));
            assert_eq!(seen.lock().unwrap().len(), before);
            let opted_in = ActiveScanRequest { allow_state_changing: true, ..request };
            let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                opted_in.clone(), 36, None, None).await.unwrap();
            assert!(!scan.incomplete, "{path}: {:?}", scan.skipped_checks);
            let cors = scan.check_coverage.iter().find(|check|
                check.check_id == "active.cors_arbitrary_origin_credentials").unwrap();
            assert_eq!(cors.status, CheckCoverageStatus::Completed, "{path}");
            assert_eq!(cors.insertion_point, "header:Origin");
            assert_eq!(cors.probe_exchange_ids.len(), 2);
            assert_eq!(cors.finding_ids.len(), usize::from(route == "vuln"), "{path}");
            let mut origins = Vec::new();
            for id in &cors.probe_exchange_ids {
                let probe = store.get_exchange(&project_id, id).unwrap().unwrap();
                assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
                assert_eq!(probe.summary.source, TrafficSource::Scanner);
                let (_, offset, _) = spidertron_core::http::find_header_end(&probe.req_raw).unwrap();
                assert_eq!(&probe.req_raw[offset..], body.as_bytes());
                assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                    .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
                let parsed = spidertron_core::http::parse_raw_request(&probe.req_raw).unwrap();
                assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap()
                    .parse::<usize>().unwrap(), body.len());
                origins.push(spidertron_core::http::header_value(&parsed.headers, "origin").unwrap().to_string());
            }
            assert_ne!(origins[0], origins[1]);
            if route == "vuln" {
                let finding = scan.findings.iter().find(|finding|
                    finding.rule_id == "active.cors_arbitrary_origin_credentials").unwrap();
                assert!(finding.evidence.contains(&base.exchange.id));
                assert!(!finding.evidence.contains("synthetic=secret"));
                let partial = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                    opted_in, 11, None, None).await.unwrap();
                let skipped = partial.check_coverage.iter().find(|check|
                    check.check_id == "active.cors_arbitrary_origin_credentials").unwrap();
                assert_eq!(skipped.status, CheckCoverageStatus::Skipped);
                assert!(skipped.reason.as_deref().unwrap().contains("budget"));
                assert!(partial.incomplete);
            }
        }
    }
    target.abort();
}

#[tokio::test]
async fn extended_get_audits_all_six_query_fields_before_deep_checks() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                let target = line.split_whitespace().nth(1).unwrap_or("");
                let value = target.split('&').find_map(|part| part.strip_prefix("last=")).unwrap_or("");
                let body = if target.starts_with("/vuln?") && value.starts_with("spdr_ref_") {
                    format!("<html>{value}</html>")
                } else { "<html>ready</html>".to_string() };
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();
    for route in ["vuln", "fixed"] {
        let raw = format!("GET /{route}?a=1&b=2&c=3&d=4&e=5&last=seed HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n");
        let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false, raw_request: raw.into_bytes(), auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        let request = ActiveScanRequest { project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())), allow_state_changing: false };
        let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
            request.clone(), 36, None, None).await.unwrap();
        assert_eq!(scan.probes_sent, 30, "{route}: {:?}", scan.skipped_checks);
        assert!(!scan.incomplete, "{route}: {:?}", scan.skipped_checks);
        let last = scan.check_coverage.iter().find(|check|
            check.check_id == "active.reflected_html_marker" && check.insertion_point == "query:last").unwrap();
        assert_eq!(last.status, CheckCoverageStatus::Completed);
        assert_eq!(last.probe_exchange_ids.len(), 1);
        assert_eq!(last.finding_ids.len(), usize::from(route == "vuln"));
        let probe = store.get_exchange(&project_id, &last.probe_exchange_ids[0]).unwrap().unwrap();
        assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
        assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
            .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
        assert!(probe.req_raw.windows(b"?a=1&b=2&c=3&d=4&e=5&last=spdr_ref_".len())
            .any(|part| part == b"?a=1&b=2&c=3&d=4&e=5&last=spdr_ref_"));
        if route == "vuln" {
            let partial = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                request, 15, None, None).await.unwrap();
            assert_eq!(partial.probes_sent, 15);
            assert!(partial.incomplete);
            let last = partial.check_coverage.iter().find(|check|
                check.check_id == "active.reflected_html_marker" && check.insertion_point == "query:last").unwrap();
            assert_eq!(last.status, CheckCoverageStatus::Skipped);
            assert!(last.reason.as_deref().unwrap().contains("budget"));
        }
    }
    target.abort();
}

#[tokio::test]
async fn extended_open_redirect_check_distinguishes_external_targets_from_safe_redirects() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let request = String::from_utf8_lossy(&raw);
                let path = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");
                let route = path.split('?').next().unwrap_or("/");
                let value = path.split_once("next=").map(|(_, value)| value.split('&').next().unwrap_or(""))
                    .unwrap_or("");
                let synthetic = value.starts_with("https://spdr-") && value.ends_with(".invalid/landing");
                let (status, headers, body) = match route {
                    "/vuln" | "/vuln200" if synthetic =>
                        ("302 Found", format!("Location: {value}\r\n"), "redirect"),
                    "/vuln200" => ("200 OK", String::new(), ""),
                    "/duplicate" if synthetic =>
                        ("302 Found", format!("Location: {value}\r\nLocation: {value}\r\n"), "redirect"),
                    "/body-marker" if synthetic =>
                        ("200 OK", format!("Location: {value}\r\n"), "echo"),
                    "/relative" if synthetic =>
                        ("302 Found", format!("Location: /return?next={value}\r\n"), "redirect"),
                    _ => ("302 Found", "Location: /home\r\n".into(), "redirect"),
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for route in ["/vuln", "/vuln200", "/allowlist", "/duplicate", "/body-marker", "/relative"] {
        let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false,
            raw_request: format!("GET {route}?next=/home HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Dup: one\r\nX-Dup: two\r\nCookie: session=synthetic\r\nConnection: close\r\n\r\n").into_bytes(),
            auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        let request = ActiveScanRequest { project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())), allow_state_changing: false };
        let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), request.clone(),
            13, None, None).await.unwrap();
        let expected_probes = if route == "/vuln200" { 9 } else { 5 };
        assert_eq!(scan.probes_sent, expected_probes, "{route}");
        assert_eq!(scan.check_registry_version, ACTIVE_CHECK_REGISTRY_VERSION);
        assert_eq!(scan.check_coverage.len(), 12, "{route}");
        assert!(!scan.incomplete, "{route}: {:?}", scan.skipped_checks);
        let redirect = scan.check_coverage.iter().find(|check|
            check.check_id == "active.server_side_open_redirect").unwrap();
        assert_eq!(redirect.status, CheckCoverageStatus::Completed, "{route}");
        assert_eq!(redirect.insertion_point, "query:next");
        assert_eq!(redirect.probe_exchange_ids.len(), 2);
        let vulnerable = route == "/vuln" || route == "/vuln200";
        assert_eq!(redirect.finding_ids.len(), usize::from(vulnerable), "{route}");
        let mut destinations = Vec::new();
        for probe_id in &redirect.probe_exchange_ids {
            let probe = store.get_exchange(&project_id, probe_id).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
            let text = String::from_utf8_lossy(&probe.req_raw);
            assert!(text.contains("X-Dup: one\r\nX-Dup: two\r\nCookie: session=synthetic"));
            let destination = text.lines().next().unwrap().split("next=").nth(1).unwrap()
                .split_whitespace().next().unwrap().to_string();
            assert!(destination.starts_with("https://spdr-"));
            destinations.push(destination);
        }
        assert_ne!(destinations[0], destinations[1]);
        if vulnerable {
            let finding = scan.findings.iter().find(|finding|
                finding.rule_id == "active.server_side_open_redirect").unwrap();
            assert_eq!(finding.confidence, "medium");
            assert!(finding.evidence.contains(&base.exchange.id));
            assert!(finding.evidence.contains(&redirect.probe_exchange_ids[0]));
            assert!(finding.evidence.contains(&redirect.probe_exchange_ids[1]));
            assert!(!finding.evidence.contains("session=synthetic"));
            let limited = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), request,
                4, None, None).await.unwrap();
            assert_eq!(limited.probes_sent, 3);
            assert!(limited.incomplete);
            let check = limited.check_coverage.iter().find(|check|
                check.check_id == "active.server_side_open_redirect").unwrap();
            assert_eq!(check.status, CheckCoverageStatus::Skipped);
            assert!(check.reason.as_deref().unwrap().contains("budget"));
        }
    }
    target.abort();
}

#[tokio::test]
async fn extended_http_oast_url_fetch_confirms_two_callbacks_with_fixed_and_echo_controls() {
    use spidertron_proxy::oast::OastManager;
    use spidertron_proxy::scanner::run_extended_active_scan_with_oast;
    use spidertron_core::crawl::parse_quickscan_target;

    let (store, ctx, project_id, task_id) = setup_ctx();
    let oast = Arc::new(OastManager::new());
    let callback = oast.start_listener(store.clone(), "127.0.0.1:0", None).await.unwrap();
    let callback_port = callback.listen_addr.as_deref().unwrap()
        .rsplit_once(':').unwrap().1.parse::<u16>().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut leftover = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut leftover).await else { return; };
                let request = String::from_utf8_lossy(&raw);
                let target_path = request.lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("/");
                let route = target_path.split('?').next().unwrap_or("/");
                let body = spidertron_core::http::find_header_end(&raw)
                    .and_then(|(_, start, _)| std::str::from_utf8(&raw[start..]).ok())
                    .unwrap_or("");
                let value = if route == "/form" {
                    body.split_once("url=").map(|(_, value)| value.split('&').next().unwrap_or("")
                        .replace("%3A", ":").replace("%2F", "/")).unwrap_or_default()
                } else if route == "/json" {
                    serde_json::from_str::<serde_json::Value>(body).ok()
                        .and_then(|json| json["nested"]["url"].as_str().map(str::to_string))
                        .unwrap_or_default()
                } else {
                    target_path.split_once("url=").map(|(_, value)|
                        value.split('&').next().unwrap_or("").to_string()).unwrap_or_default()
                };
                if matches!(route, "/vulnerable" | "/form" | "/json") && value.starts_with("http://") {
                    if let Ok(parsed) = parse_quickscan_target(&value) {
                        if parsed.url.host == "127.0.0.1" && parsed.url.port == callback_port {
                            if let Ok(mut callback_socket) = tokio::net::TcpStream::connect(
                                ("127.0.0.1", callback_port)).await {
                                let request = format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1:{callback_port}\r\nConnection: close\r\n\r\n",
                                    parsed.url.request_target());
                                let _ = callback_socket.write_all(request.as_bytes()).await;
                                let mut response = [0u8; 256];
                                let _ = callback_socket.read(&mut response).await;
                            }
                        }
                    }
                }
                let response_body = if route == "/echo" { value.as_str() } else { "ok" };
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}", response_body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for route in ["/vulnerable", "/fixed", "/echo"] {
        let baseline = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false,
            raw_request: format!("GET {route}?url=seed HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n").into_bytes(),
            auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        let request = ActiveScanRequest {
            project_id: project_id.clone(), exchange_id: baseline.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
            allow_state_changing: false,
        };
        let scan = run_extended_active_scan_with_oast(store.clone(), ctx.events.clone(), request.clone(),
            40, None, None, Some(oast.as_ref())).await.unwrap();
        let check = scan.check_coverage.iter().find(|check|
            check.check_id == "active.http_oast_url_fetch").unwrap();
        assert_eq!(check.status, CheckCoverageStatus::Completed, "{route}: {check:?}");
        assert_eq!(check.insertion_point, "query:url");
        assert_eq!(check.baseline_exchange_id, baseline.exchange.id);
        assert_eq!(check.probe_exchange_ids.len(), 2);
        assert_eq!(check.finding_ids.len(), usize::from(route == "/vulnerable"));
        for probe_id in &check.probe_exchange_ids {
            let probe = store.get_exchange(&project_id, probe_id).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(baseline.exchange.id.as_str()));
            assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
        }
        let tokens: Vec<_> = oast.list_project_tokens(store.as_ref(), &project_id).into_iter()
            .filter(|token| token.source_exchange_id.as_deref() == Some(baseline.exchange.id.as_str())
                && token.check_id.as_deref() == Some("active.http_oast_url_fetch")).collect();
        assert_eq!(tokens.len(), 2);
        let interactions = oast.list_project_interactions(store.as_ref(), &project_id, None);
        for token in &tokens {
            let count = interactions.iter().filter(|interaction|
                interaction.token.as_deref() == Some(token.token.as_str())).count();
            assert_eq!(count, usize::from(route == "/vulnerable"));
        }
        if route == "/vulnerable" {
            let finding = scan.findings.iter().find(|finding|
                finding.rule_id == "active.http_oast_url_fetch").unwrap();
            assert!(finding.evidence.contains(&check.probe_exchange_ids[0]));
            assert!(finding.evidence.contains(&check.probe_exchange_ids[1]));
            assert!(!finding.evidence.contains(&tokens[0].token));
            assert!(!finding.evidence.contains("synthetic"));
            let before = oast.list_project_tokens(store.as_ref(), &project_id).len();
            let limited = run_extended_active_scan_with_oast(store.clone(), ctx.events.clone(),
                request, 1, None, None, Some(oast.as_ref())).await.unwrap();
            let limited_check = limited.check_coverage.iter().find(|check|
                check.check_id == "active.http_oast_url_fetch").unwrap();
            assert_eq!(limited_check.status, CheckCoverageStatus::Skipped);
            assert!(limited_check.reason.as_deref().unwrap().contains("budget"));
            assert!(limited.incomplete);
            assert_eq!(oast.list_project_tokens(store.as_ref(), &project_id).len(), before);
        }
    }
    for (route, content_type, body, sibling) in [
        ("/form", "application/x-www-form-urlencoded", "url=seed&keep=unchanged", "keep=unchanged"),
        ("/json", "application/json", r#"{"nested":{"url":"seed"},"keep":"unchanged"}"#, r#""keep":"unchanged""#),
    ] {
        let baseline = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false,
            raw_request: format!("POST {route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes(),
            auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        let request = ActiveScanRequest {
            project_id: project_id.clone(), exchange_id: baseline.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
            allow_state_changing: false,
        };
        let before = oast.list_project_tokens(store.as_ref(), &project_id).len();
        assert!(run_extended_active_scan_with_oast(store.clone(), ctx.events.clone(), request.clone(),
            40, None, None, Some(oast.as_ref())).await.unwrap_err().contains("allow_state_changing"));
        assert_eq!(oast.list_project_tokens(store.as_ref(), &project_id).len(), before);
        let scan = run_extended_active_scan_with_oast(store.clone(), ctx.events.clone(),
            ActiveScanRequest { allow_state_changing: true, ..request },
            40, None, None, Some(oast.as_ref())).await.unwrap();
        let check = scan.check_coverage.iter().find(|check|
            check.check_id == "active.http_oast_url_fetch").unwrap();
        assert_eq!(check.status, CheckCoverageStatus::Completed, "{route}: {check:?}");
        assert!(check.insertion_point.starts_with(if route == "/form" { "form:url" } else { "json:/nested/url@" }));
        assert_eq!(check.finding_ids.len(), 1, "{route}: {check:?}");
        assert_eq!(check.probe_exchange_ids.len(), 2);
        for probe_id in &check.probe_exchange_ids {
            let probe = store.get_exchange(&project_id, probe_id).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(baseline.exchange.id.as_str()));
            assert!(String::from_utf8_lossy(&probe.req_raw).contains(sibling));
            assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
        }
        let tokens: Vec<_> = oast.list_project_tokens(store.as_ref(), &project_id).into_iter()
            .filter(|token| token.source_exchange_id.as_deref() == Some(baseline.exchange.id.as_str())
                && token.check_id.as_deref() == Some("active.http_oast_url_fetch")).collect();
        assert_eq!(tokens.len(), 2);
        let interactions = oast.list_project_interactions(store.as_ref(), &project_id, None);
        assert!(tokens.iter().all(|token| interactions.iter().any(|interaction|
            interaction.token.as_deref() == Some(token.token.as_str()))));
    }
    oast.stop_listener();
    target.abort();
}

#[tokio::test]
async fn extended_open_redirect_audits_opted_in_recorded_post_values() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;
    use std::sync::Mutex;

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let observed = Arc::clone(&seen);
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let observed = Arc::clone(&observed);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let (_, offset, _) = spidertron_core::http::find_header_end(&raw).unwrap();
                let route = String::from_utf8_lossy(&raw).lines().next().unwrap_or("")
                    .split_whitespace().nth(1).unwrap_or("").to_string();
                let body = &raw[offset..];
                let destination = if route.starts_with("/form-") {
                    String::from_utf8_lossy(body).split('&')
                        .filter_map(|part| part.strip_prefix("next="))
                        .find(|value| !value.is_empty()).unwrap_or("")
                        .replace("%3A", ":").replace("%2F", "/")
                } else {
                    serde_json::from_slice::<serde_json::Value>(body).unwrap()["item"]["next"]
                        .as_str().unwrap_or("").to_string()
                };
                observed.lock().unwrap().push(raw);
                let synthetic = destination.starts_with("https://spdr-")
                    && destination.ends_with(".invalid/landing");
                let (status, locations) = if synthetic && route.ends_with("-vuln") {
                    ("302 Found", format!("Location: {destination}\r\n"))
                } else if synthetic && route.ends_with("-duplicate") {
                    ("302 Found", format!("Location: {destination}\r\nLocation: {destination}\r\n"))
                } else if synthetic && route.ends_with("-relative") {
                    ("302 Found", "Location: /home\r\n".into())
                } else { ("200 OK", String::new()) };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{locations}Content-Length: 5\r\nConnection: close\r\n\r\nready");
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for kind in ["form", "json"] {
        for route in ["vuln", "fixed", "duplicate", "relative"] {
            let path = format!("/{kind}-{route}");
            let body = if kind == "form" {
                "next=&next=%2Fhome&keep=raw%ff&a=1&b=2&last=6".to_string()
            } else {
                r#"{ "item": { "next": "/home", "keep": "yes" }, "flag": true }"#.to_string()
            };
            let content_type = if kind == "form" { "application/x-www-form-urlencoded" } else { "application/json" };
            let raw_request = format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nCookie: session=synthetic\r\nConnection: close\r\n\r\n{body}", body.len());
            let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
                project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
                use_tls: false, raw_request: raw_request.into_bytes(), auto_content_length: false,
                source: TrafficSource::Replay,
                attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
                parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
                protocol: Default::default(), raw_h2_headers: None, session_id: None,
                protected_fields: Vec::new(),
            }).await;
            assert_eq!(base.exchange.status_code, Some(200));
            let request = ActiveScanRequest { project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())), allow_state_changing: false };
            let before = seen.lock().unwrap().len();
            assert!(run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                request.clone(), 34, None, None).await.unwrap_err().contains("explicit allow_state_changing"));
            assert_eq!(seen.lock().unwrap().len(), before);
            let opted_in = ActiveScanRequest { allow_state_changing: true, ..request };
            let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                opted_in.clone(), 34, None, None).await.unwrap();
            assert!(!scan.incomplete, "{path}: {:?}", scan.skipped_checks);
            if kind == "form" {
                let last = scan.check_coverage.iter().find(|check|
                    check.check_id == "active.reflected_html_marker" && check.insertion_point == "form:last").unwrap();
                assert_eq!(last.status, CheckCoverageStatus::Completed);
                assert_eq!(last.probe_exchange_ids.len(), 1);
            }
            let check = scan.check_coverage.iter().find(|check|
                check.check_id == "active.server_side_open_redirect").unwrap();
            assert_eq!(check.status, CheckCoverageStatus::Completed, "{path}: {:?}", scan.skipped_checks);
            assert!(check.insertion_point.starts_with(if kind == "form" { "form:next#2" } else { "json:/item/next@" }));
            assert_eq!(check.probe_exchange_ids.len(), 2);
            assert_eq!(check.finding_ids.len(), usize::from(route == "vuln"), "{path}");
            for id in &check.probe_exchange_ids {
                let probe = store.get_exchange(&project_id, id).unwrap().unwrap();
                assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
                assert_eq!(probe.summary.source, TrafficSource::Scanner);
                assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                    .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
                let (_, offset, _) = spidertron_core::http::find_header_end(&probe.req_raw).unwrap();
                let parsed = spidertron_core::http::parse_raw_request(&probe.req_raw).unwrap();
                assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap()
                    .parse::<usize>().unwrap(), probe.req_raw.len() - offset);
                if kind == "form" {
                    assert!(probe.req_raw[offset..].starts_with(b"next=&next=https%3A%2F%2Fspdr-"));
                    assert!(probe.req_raw[offset..].windows(b"&keep=raw%ff".len())
                        .any(|part| part == b"&keep=raw%ff"));
                    assert!(probe.req_raw[offset..].ends_with(b"&last=6"));
                } else {
                    let json: serde_json::Value = serde_json::from_slice(&probe.req_raw[offset..]).unwrap();
                    assert_eq!(json["item"]["keep"], "yes");
                    assert_eq!(json["flag"], true);
                }
            }
            if route == "vuln" {
                let finding = scan.findings.iter().find(|finding|
                    finding.rule_id == "active.server_side_open_redirect").unwrap();
                assert!(finding.evidence.contains(&base.exchange.id));
                assert!(!finding.evidence.contains("session=synthetic"));
                let partial = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                    opted_in, if kind == "form" { 19 } else { 11 }, None, None).await.unwrap();
                let skipped = partial.check_coverage.iter().find(|check|
                    check.check_id == "active.server_side_open_redirect").unwrap();
                assert_eq!(skipped.status, CheckCoverageStatus::Skipped);
                assert!(skipped.reason.as_deref().unwrap().contains("budget"));
                assert!(partial.incomplete);
            }
        }
    }
    target.abort();
}

#[tokio::test]
async fn extended_template_expression_check_distinguishes_rendering_from_reflection() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let request = String::from_utf8_lossy(&raw);
                let path = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");
                let route = path.split('?').next().unwrap_or("/");
                let value = path.split_once("q=").map(|(_, value)| value.split('&').next().unwrap_or(""))
                    .unwrap_or("");
                let rendered = value.split_once("%7B%7B")
                    .and_then(|(prefix, rest)| rest.split_once("%7D%7D").map(|(expression, suffix)| (prefix, expression, suffix)))
                    .and_then(|(prefix, expression, suffix)| expression.split_once("%2A")
                        .and_then(|(left, right)| Some((prefix, left.parse::<u32>().ok()? * right.parse::<u32>().ok()?, suffix))))
                    .map(|(prefix, product, suffix)| format!("{prefix}{product}{suffix}"));
                let is_expression = rendered.is_some();
                let body = match route {
                    "/vulnerable" | "/status" | "/type" => rendered.unwrap_or_else(|| "baseline".into()),
                    "/echo" => value.to_string(),
                    "/client" => format!("<script>window.value='{value}'</script>"),
                    "/static" => "spdr static product 494949".into(),
                    _ => "fixed".into(),
                };
                let status = if route == "/status" && is_expression { "403 Forbidden" } else { "200 OK" };
                let content_type = if route == "/type" && is_expression { "text/plain" } else { "text/html" };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for route in ["/vulnerable", "/fixed", "/echo", "/client", "/static", "/status", "/type"] {
        let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false,
            raw_request: format!("GET {route}?q=alpha HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Dup: one\r\nX-Dup: two\r\nCookie: session=synthetic\r\nConnection: close\r\n\r\n").into_bytes(),
            auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        let request = ActiveScanRequest { project_id: project_id.clone(), exchange_id: base.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())), allow_state_changing: false };
        let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), request.clone(),
            15, None, None).await.unwrap();
        assert!(!scan.incomplete, "{route}: {:?}", scan.skipped_checks);
        assert_eq!(scan.check_registry_version, ACTIVE_CHECK_REGISTRY_VERSION);
        assert_eq!(scan.check_coverage.len(), 12);
        let check = scan.check_coverage.iter().find(|check|
            check.check_id == "active.template_arithmetic_expression").unwrap();
        assert_eq!(check.status, CheckCoverageStatus::Completed, "{route}");
        assert_eq!(check.probe_exchange_ids.len(), 2, "{route}");
        assert_eq!(check.finding_ids.len(), usize::from(route == "/vulnerable"), "{route}");
        for probe_id in &check.probe_exchange_ids {
            let probe = store.get_exchange(&project_id, probe_id).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
            let duplicate_headers = b"X-Dup: one\r\nX-Dup: two\r\n";
            assert!(probe.req_raw.windows(duplicate_headers.len()).any(|part| part == duplicate_headers));
        }
        if route == "/vulnerable" {
            let finding = scan.findings.iter().find(|finding|
                finding.rule_id == "active.template_arithmetic_expression").unwrap();
            assert_eq!(finding.confidence, "medium");
            assert!(finding.evidence.contains(&base.exchange.id));
            assert!(check.probe_exchange_ids.iter().all(|id| finding.evidence.contains(id)));
            assert!(!finding.evidence.contains("session=synthetic"));
            let partial = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(), request,
                10, None, None).await.unwrap();
            let skipped = partial.check_coverage.iter().find(|check|
                check.check_id == "active.template_arithmetic_expression").unwrap();
            assert_eq!(skipped.status, CheckCoverageStatus::Skipped);
            assert!(skipped.reason.as_deref().unwrap().contains("budget"));
            assert!(partial.incomplete);
        }
    }
    target.abort();
}

#[tokio::test]
async fn extended_numeric_sql_differential_on_real_sqlite_get_form_and_json() {
    use spidertron_proxy::scanner::run_extended_active_scan_with_limits;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    fn decode(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'%' && index + 2 < bytes.len() {
                if let Ok(hex) = std::str::from_utf8(&bytes[index + 1..index + 3]) {
                    if let Ok(decoded) = u8::from_str_radix(hex, 16) {
                        out.push(decoded);
                        index += 3;
                        continue;
                    }
                }
            }
            out.push(if bytes[index] == b'+' { b' ' } else { bytes[index] });
            index += 1;
        }
        String::from_utf8(out).unwrap()
    }

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let observed = Arc::clone(&seen);
    let noise = Arc::new(AtomicUsize::new(0));
    let server_noise = Arc::clone(&noise);
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let observed = Arc::clone(&observed);
            let noise = Arc::clone(&server_noise);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let route = path.split('?').next().unwrap_or("/");
                let kind = route.split('-').nth(0).unwrap_or("");
                let input = if matches!(kind, "/json" | "/jsonnum" | "/jsonmix") {
                    let (_, offset, _) = spidertron_core::http::find_header_end(&raw).unwrap();
                    let json: serde_json::Value = serde_json::from_slice(&raw[offset..]).unwrap();
                    json["item"]["id"].as_str().map(str::to_string)
                        .or_else(|| json["item"]["id"].as_number().map(ToString::to_string))
                        .unwrap_or_default()
                } else if kind == "/form" {
                    let (_, offset, _) = spidertron_core::http::find_header_end(&raw).unwrap();
                    let body = std::str::from_utf8(&raw[offset..]).unwrap();
                    decode(body.split('&').find_map(|part| part.strip_prefix("id=")).unwrap_or(""))
                } else {
                    decode(path.split('?').nth(1).unwrap_or("").split('&')
                        .find_map(|part| part.strip_prefix("id=")).unwrap_or(""))
                };
                let selected = {
                    let conn = rusqlite::Connection::open_in_memory().unwrap();
                    conn.execute_batch("CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT); INSERT INTO items VALUES (1, 'alpha'), (-1, 'alpha');").unwrap();
                    if route.ends_with("fixed") {
                        conn.query_row("SELECT name FROM items WHERE id = ?1", [&input],
                            |row| row.get::<_, String>(0)).unwrap_or_else(|_| "none".into())
                    } else {
                        let query = format!("SELECT name FROM items WHERE id = {input}");
                        conn.query_row(&query, [], |row| row.get::<_, String>(0))
                            .unwrap_or_else(|_| "none".into())
                    }
                };
                let probed = input.contains(" AND ");
                let body = if route.ends_with("echo") { input }
                    else if route.ends_with("noisy") {
                        format!("{selected}-{}", noise.fetch_add(1, Ordering::SeqCst))
                    } else if route.ends_with("existing-error") { "SQLSTATE[42000] existing error".into() }
                    else { selected };
                let status = if route.ends_with("status") && probed { "403 Forbidden" }
                    else { "200 OK" };
                let content_type = if route.ends_with("type") && probed { "application/json" }
                    else { "text/plain" };
                observed.lock().unwrap().push(raw);
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for kind in ["get", "form", "json", "jsonnum", "jsonmix"] {
        let routes: &[&str] = if kind == "get" {
            &["vuln", "fixed", "echo", "noisy", "existing-error", "status", "type"]
        } else { &["vuln", "fixed", "echo"] };
        for route in routes {
            let path = format!("/{kind}-{route}");
            let raw_request = if kind == "get" {
                format!("GET {path}?id=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n").into_bytes()
            } else {
                let (content_type, body): (&str, Vec<u8>) = if kind == "json" {
                    ("application/json", br#" {"item":{"id":"1","keep":"yes"},"flag":true} "#.to_vec())
                } else if kind == "jsonnum" {
                    ("application/json", br#" {"item":{"id":1},"flag":true} "#.to_vec())
                } else if kind == "jsonmix" {
                    ("application/json", br#" {"item":{"id":1},"later":"2","flag":true} "#.to_vec())
                } else {
                    ("application/x-www-form-urlencoded", b"id=1&keep=%ff+raw".to_vec())
                };
                [format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n", body.len()).into_bytes(), body].concat()
            };
            let baseline = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
                project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
                use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
                attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
                parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
                protocol: Default::default(), raw_h2_headers: None, session_id: None,
                protected_fields: Vec::new(),
            }).await;
            assert_eq!(baseline.exchange.status_code, Some(200));
            let request = ActiveScanRequest {
                project_id: project_id.clone(), exchange_id: baseline.exchange.id.clone(),
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
                allow_state_changing: false,
            };
            if kind != "get" {
                let before = seen.lock().unwrap().len();
                assert!(run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                    request.clone(), 21, None, None).await.unwrap_err().contains("explicit allow_state_changing"));
                assert_eq!(seen.lock().unwrap().len(), before);
            }
            let request = ActiveScanRequest { allow_state_changing: kind != "get", ..request };
            let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                request.clone(), 21, None, None).await.unwrap();
            let numeric = scan.check_coverage.iter().find(|check|
                check.check_id == "active.boolean_sqli_numeric").unwrap();
            assert_eq!(numeric.status, if *route == "existing-error" {
                CheckCoverageStatus::Skipped
            } else { CheckCoverageStatus::Completed }, "{path}: {:?}", scan.skipped_checks);
            assert_eq!(numeric.probe_exchange_ids.len(), if *route == "existing-error" { 0 } else { 4 });
            assert_eq!(numeric.finding_ids.len(), usize::from(*route == "vuln"), "{path}");
            assert!(numeric.insertion_point.starts_with(match kind {
                "get" => "query:id", "form" => "form:id", "jsonnum" | "jsonmix" => "json_number:/item/id@", _ => "json:/item/id@",
            }));
            assert_eq!(scan.check_coverage.len(), if kind == "form" || kind == "json" { 15 } else { 12 });
            for id in &numeric.probe_exchange_ids {
                let probe = store.get_exchange(&project_id, id).unwrap().unwrap();
                assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(baseline.exchange.id.as_str()));
                assert_eq!(probe.summary.source, TrafficSource::Scanner);
                assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                    .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
                if kind != "get" {
                    let parsed = spidertron_core::http::parse_raw_request(&probe.req_raw).unwrap();
                    let (_, offset, _) = spidertron_core::http::find_header_end(&probe.req_raw).unwrap();
                    assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap()
                        .parse::<usize>().unwrap(), probe.req_raw.len() - offset);
                    if kind == "form" {
                        assert!(probe.req_raw[offset..].ends_with(b"&keep=%ff+raw"));
                    } else {
                        let json: serde_json::Value = serde_json::from_slice(&probe.req_raw[offset..]).unwrap();
                        if kind == "json" {
                            assert_eq!(json["item"]["keep"], "yes");
                        } else {
                            assert!(json["item"]["id"].as_str().unwrap().starts_with("1 AND "));
                            if kind == "jsonmix" {
                                assert_eq!(json["later"], "2");
                            }
                        }
                        assert_eq!(json["flag"], true);
                    }
                }
            }
            if *route == "vuln" {
                let finding = scan.findings.iter().find(|finding|
                    finding.rule_id == "active.boolean_sqli_numeric").unwrap();
                assert_eq!(finding.confidence, "medium");
                assert!(finding.evidence.contains(&baseline.exchange.id));
                assert!(numeric.probe_exchange_ids.iter().all(|id| finding.evidence.contains(id)));
                assert!(!finding.evidence.contains("keep=%ff+raw"));
                let partial = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                    request, if kind == "get" { 14 } else if kind == "jsonnum" { 3 }
                        else if kind == "jsonmix" { 12 } else { 15 }, None, None).await.unwrap();
                let skipped = partial.check_coverage.iter().find(|check|
                    check.check_id == "active.boolean_sqli_numeric").unwrap();
                assert_eq!(skipped.status, CheckCoverageStatus::Skipped);
                assert!(skipped.reason.as_deref().unwrap().contains("budget"));
                assert!(partial.incomplete);
            }
        }
    }
    for (kind, value) in [
        ("get", "-1"), ("get", "1.0"), ("get", "1e0"),
        ("form", "1.0"), ("json", "-1"), ("jsonnum", "1e0"),
    ] {
        for route in ["vuln", "fixed"] {
            let path = format!("/{kind}-{route}");
            let raw_request = if kind == "get" {
                format!("GET {path}?id={value} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n").into_bytes()
            } else {
                let (content_type, body) = if kind == "form" {
                    ("application/x-www-form-urlencoded", format!("id={value}&keep=%ff+raw").into_bytes())
                } else if kind == "json" {
                    ("application/json", format!(r#"{{"item":{{"id":"{value}","keep":"yes"}},"flag":true}}"#).into_bytes())
                } else {
                    ("application/json", format!(r#"{{"item":{{"id":{value}}},"flag":true}}"#).into_bytes())
                };
                [format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n", body.len()).into_bytes(), body].concat()
            };
            let baseline = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
                project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
                use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
                attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
                parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
                protocol: Default::default(), raw_h2_headers: None, session_id: None,
                protected_fields: Vec::new(),
            }).await;
            assert_eq!(baseline.exchange.status_code, Some(200), "{kind} {value} {route}");
            let scan = run_extended_active_scan_with_limits(store.clone(), ctx.events.clone(),
                ActiveScanRequest {
                    project_id: project_id.clone(), exchange_id: baseline.exchange.id.clone(),
                    attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
                    allow_state_changing: kind != "get",
                }, 21, None, None).await.unwrap();
            let numeric = scan.check_coverage.iter().find(|check|
                check.check_id == "active.boolean_sqli_numeric").unwrap();
            assert_eq!(numeric.status, CheckCoverageStatus::Completed, "{kind} {value} {route}");
            assert_eq!(numeric.probe_exchange_ids.len(), 4);
            assert_eq!(numeric.finding_ids.len(), usize::from(route == "vuln"), "{kind} {value} {route}");
            for id in &numeric.probe_exchange_ids {
                let probe = store.get_exchange(&project_id, id).unwrap().unwrap();
                assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(baseline.exchange.id.as_str()));
                assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                    .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
            }
        }
    }
    target.abort();
}

#[tokio::test]
async fn intrusive_pg_timing_check_distinguishes_delays_from_fixed_and_noisy_targets() {
    use spidertron_proxy::scanner::run_intrusive_active_scan_with_oast;
    use std::sync::Mutex;
    use std::time::Duration;

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let captured = Arc::clone(&seen);
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let captured = Arc::clone(&captured);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let request = String::from_utf8_lossy(&raw);
                let path = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");
                let route = path.split('?').next().unwrap_or("/");
                let duration = if route.ends_with("-vuln") && request.contains("pg_sleep(0.9)") {
                    900
                } else if route.ends_with("-slow") { 200 } else { 0 };
                captured.lock().unwrap().push(raw.clone());
                if duration > 0 { tokio::time::sleep(Duration::from_millis(duration)).await; }
                let body = if route.ends_with("-echo") { request.into_owned() } else { "ready".into() };
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for (kind, route) in [
        ("get", "vuln"), ("get", "fixed"), ("get", "slow"), ("get", "echo"),
        ("form", "vuln"), ("form", "fixed"),
        ("json", "vuln"), ("json", "fixed"),
        ("jsonnum", "vuln"), ("jsonnum", "fixed"),
        ("getstr", "vuln"), ("getstr", "fixed"), ("getstr", "slow"), ("getstr", "echo"),
        ("formstr", "vuln"), ("formstr", "fixed"),
        ("jsonstr", "vuln"), ("jsonstr", "fixed"),
    ] {
        let path = format!("/{kind}-{route}");
        let raw_request = if kind == "get" || kind == "getstr" {
            let value = if kind == "getstr" { "alpha" } else { "1" };
            format!("GET {path}?id={value} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n").into_bytes()
        } else {
            let (content_type, body) = match kind {
                "form" => ("application/x-www-form-urlencoded", b"id=1&keep=%ff+raw".to_vec()),
                "formstr" => ("application/x-www-form-urlencoded", b"id=alpha&keep=%ff+raw".to_vec()),
                "json" => ("application/json", br#"{"item":{"id":"1","keep":"yes"}}"#.to_vec()),
                "jsonstr" => ("application/json", br#"{"item":{"id":"alpha","keep":"yes"}}"#.to_vec()),
                _ => ("application/json", br#"{"item":{"id":1},"keep":"yes"}"#.to_vec()),
            };
            [format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n", body.len()).into_bytes(), body].concat()
        };
        let baseline = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        assert_eq!(baseline.exchange.status_code, Some(200), "{path}");
        let request = ActiveScanRequest {
            project_id: project_id.clone(), exchange_id: baseline.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
            allow_state_changing: kind != "get" && kind != "getstr",
        };
        let check_id = if kind.ends_with("str") { "active.pg_time_sqli_string" }
            else { "active.pg_time_sqli_numeric" };
        // The check compares five response times and reports nothing when one of them is
        // more than 400 ms off, which a busy machine causes now and then. A vulnerable
        // route is scanned again, at most twice, until its delay is found. Every other
        // route is scanned once, so a finding there still fails.
        let mut scan = run_intrusive_active_scan_with_oast(store.clone(), ctx.events.clone(), request.clone(),
            44, None, None, None).await.unwrap();
        for _ in 0..2 {
            if route != "vuln" || scan.findings.iter().any(|finding| finding.rule_id == check_id) { break; }
            scan = run_intrusive_active_scan_with_oast(store.clone(), ctx.events.clone(), request.clone(),
                44, None, None, None).await.unwrap();
        }
        let check = scan.check_coverage.iter().find(|check|
            check.check_id == check_id).unwrap();
        let alternate_id = if kind.ends_with("str") { "active.pg_time_sqli_numeric" }
            else { "active.pg_time_sqli_string" };
        let alternate = scan.check_coverage.iter().find(|check|
            check.check_id == alternate_id).unwrap();
        assert_eq!(alternate.status, CheckCoverageStatus::Skipped, "{path}");
        assert!(alternate.probe_exchange_ids.is_empty(), "{path}");
        assert_eq!(check.status, CheckCoverageStatus::Completed, "{path}: {:?}", scan.skipped_checks);
        assert_eq!(check.probe_exchange_ids.len(), 4, "{path}");
        assert_eq!(check.finding_ids.len(), usize::from(route == "vuln"), "{path}");
        assert!(!scan.incomplete, "{path}: {:?}", scan.skipped_checks);
        for id in &check.probe_exchange_ids {
            let detail = store.get_exchange(&project_id, id).unwrap().unwrap();
            assert_eq!(detail.summary.parent_exchange_id.as_deref(), Some(baseline.exchange.id.as_str()));
            assert_eq!(detail.summary.source, TrafficSource::Scanner);
            assert!(detail.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
            if matches!(kind, "get" | "form" | "getstr" | "formstr") {
                let encoded = if kind.ends_with("str") { b"%27%20AND%20".as_slice() }
                    else { b"%20AND%20".as_slice() };
                assert!(detail.req_raw.windows(encoded.len()).any(|part| part == encoded), "{path}");
            }
            if kind == "jsonstr" {
                assert!(detail.req_raw.windows(b"' AND (SELECT 1 FROM pg_sleep(".len())
                    .any(|part| part == b"' AND (SELECT 1 FROM pg_sleep("), "{path}");
            }
            if kind != "get" && kind != "getstr" {
                let (_, offset, _) = spidertron_core::http::find_header_end(&detail.req_raw).unwrap();
                let parsed = spidertron_core::http::parse_raw_request(&detail.req_raw).unwrap();
                assert_eq!(spidertron_core::http::header_value(&parsed.headers, "content-length").unwrap()
                    .parse::<usize>().unwrap(), detail.req_raw.len() - offset);
                assert!(detail.req_raw.windows(b"keep".len()).any(|part| part == b"keep"));
            }
        }
        if route == "vuln" {
            let finding = scan.findings.iter().find(|finding|
                finding.rule_id == check_id).unwrap();
            assert!(finding.evidence.contains(&baseline.exchange.id));
            assert!(check.probe_exchange_ids.iter().all(|id| finding.evidence.contains(id)));
            assert!(!finding.evidence.contains("keep"));
            let partial = run_intrusive_active_scan_with_oast(store.clone(), ctx.events.clone(), request.clone(),
                0, None, None, None).await.unwrap();
            let skipped = partial.check_coverage.iter().find(|check|
                check.check_id == check_id).unwrap();
            assert_eq!(skipped.status, CheckCoverageStatus::Skipped);
            assert!(skipped.reason.as_deref().unwrap().contains("budget"));
            assert!(partial.incomplete);
            if kind == "formstr" || kind == "jsonstr" {
                let mut opted_out = request.clone();
                opted_out.allow_state_changing = false;
                let error = run_intrusive_active_scan_with_oast(store.clone(), ctx.events.clone(), opted_out,
                    44, None, None, None).await.unwrap_err();
                assert!(error.contains("allow_state_changing opt-in"), "{path}: {error}");
            }
        }
    }
    target.abort();
}

#[tokio::test]
async fn intrusive_host_and_forwarded_redirect_checks_require_two_markers_and_keep_scope() {
    use spidertron_proxy::scanner::run_intrusive_active_scan_with_oast;
    use std::sync::Mutex;

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let captured = Arc::clone(&seen);
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let captured = Arc::clone(&captured);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let request = String::from_utf8_lossy(&raw);
                let route = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");
                let host = request.lines().find_map(|line| line.strip_prefix("Host: ")).unwrap_or("");
                let forwarded = request.lines().find_map(|line| line.strip_prefix("X-Forwarded-Host: ")).unwrap_or("");
                captured.lock().unwrap().push(raw.clone());
                let marker = if route.starts_with("/forward") { forwarded } else { host };
                let response = if marker.starts_with("spdr-") && matches!(route, "/vuln" | "/forwardvuln") {
                    format!("HTTP/1.1 302 Found\r\nLocation: https://{marker}/landing\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                } else if marker.starts_with("spdr-") && matches!(route, "/duplicate" | "/forwardduplicate") {
                    format!("HTTP/1.1 302 Found\r\nLocation: https://{marker}/landing\r\nLocation: https://{marker}/landing\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nready".into()
                };
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    for route in ["vuln", "fixed", "duplicate", "forwardvuln", "forwardfixed", "forwardduplicate"] {
        let raw_request = format!("GET /{route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n").into_bytes();
        let baseline = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        let request = ActiveScanRequest {
            project_id: project_id.clone(), exchange_id: baseline.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
            allow_state_changing: false,
        };
        let scan = run_intrusive_active_scan_with_oast(store.clone(), ctx.events.clone(), request.clone(),
            48, None, None, None).await.unwrap();
        let check_id = if route.starts_with("forward") { "active.forwarded_host_redirect_influence" }
            else { "active.host_header_redirect_influence" };
        let check = scan.check_coverage.iter().find(|check|
            check.check_id == check_id).unwrap();
        assert_eq!(check.status, CheckCoverageStatus::Completed, "{route}: {:?}", scan.skipped_checks);
        assert_eq!(check.probe_exchange_ids.len(), 2, "{route}");
        assert_eq!(check.finding_ids.len(), usize::from(route.ends_with("vuln")), "{route}");
        assert!(!scan.incomplete, "{route}: {:?}", scan.skipped_checks);
        for id in &check.probe_exchange_ids {
            let probe = store.get_exchange(&project_id, id).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(baseline.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
            assert_eq!(probe.summary.host, "127.0.0.1");
            assert!(probe.req_raw.windows(b"X-Dup: one\r\nX-Dup: two".len())
                .any(|part| part == b"X-Dup: one\r\nX-Dup: two"));
            if route.starts_with("forward") {
                assert!(probe.req_raw.windows(b"X-Forwarded-Host: spdr-".len())
                    .any(|part| part == b"X-Forwarded-Host: spdr-"));
                assert!(probe.req_raw.windows(format!("Host: 127.0.0.1:{port}").len())
                    .any(|part| part == format!("Host: 127.0.0.1:{port}").as_bytes()));
            } else {
                assert!(probe.req_raw.windows(b"Host: spdr-".len())
                    .any(|part| part == b"Host: spdr-"));
            }
        }
        if route.ends_with("vuln") {
            let finding = scan.findings.iter().find(|finding|
                finding.rule_id == check_id).unwrap();
            assert!(finding.evidence.contains(&baseline.exchange.id));
            assert!(check.probe_exchange_ids.iter().all(|id| finding.evidence.contains(id)));
            assert!(!finding.evidence.contains("spdr-"));
            let partial = run_intrusive_active_scan_with_oast(store.clone(), ctx.events.clone(), request,
                0, None, None, None).await.unwrap();
            let skipped = partial.check_coverage.iter().find(|check|
                check.check_id == check_id).unwrap();
            assert_eq!(skipped.status, CheckCoverageStatus::Skipped);
            assert!(skipped.reason.as_deref().unwrap().contains("budget"));
            assert!(partial.incomplete);
        }
    }
    assert!(seen.lock().unwrap().len() >= 18);
    target.abort();
}

#[tokio::test]
async fn embedded_source_map_finding_requires_anonymous_valid_map_and_omits_source_text() {
    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let request = String::from_utf8_lossy(&raw);
                let route = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");
                let status = if route == "/missing.js.map" { "404 Not Found" } else { "200 OK" };
                let body = if route == "/empty.js.map" {
                    r#"{"version":3,"mappings":"AAAA","sources":["src/app.ts"],"sourcesContent":[null]}"#
                } else {
                    r#"{"version":3,"mappings":"AAAA","sources":["src/app.ts"],"sourcesContent":["export const syntheticSecret = 'private-demo';"]}"#
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    for (path, extra_header, expected) in [
        ("/app.js.map", "", true),
        ("/empty.js.map", "", false),
        ("/not-map.json", "", false),
        ("/missing.js.map", "", false),
        ("/auth.js.map", "Authorization: Bearer synthetic-token\r\n", false),
        ("/cookie.js.map", "Cookie: sid=synthetic-cookie\r\n", false),
    ] {
        let raw_request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{extra_header}Connection: close\r\n\r\n").into_bytes();
        let exchange = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false, raw_request, auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        let findings = run_passive_checks(store.clone(), ctx.events.clone(), &project_id,
            &exchange.exchange.id, None);
        let map: Vec<_> = findings.iter().filter(|finding|
            finding.rule_id == "passive.embedded_source_map").collect();
        assert_eq!(!map.is_empty(), expected, "{path}: {findings:?}");
        for finding in map {
            assert_eq!(finding.exchange_id.as_deref(), Some(exchange.exchange.id.as_str()));
            assert!(!finding.evidence.contains("src/app.ts"));
            assert!(!finding.evidence.contains("private-demo"));
            assert!(!finding.description.contains("private-demo"));
        }
    }
    target.abort();
}

#[tokio::test]
async fn par01_byte_fidelity_and_failure_complete_capture_across_proxy_intercept_and_replay() {
    use spidertron_proxy::{send_raw_request_with_limits, WireReadLimits};

    let (store, ctx, project_id, task_id) = setup_ctx();
    let proxy = ProxyServer::start("127.0.0.1:0", ctx.clone()).await.unwrap();
    let proxy_addr = proxy.local_addr();

    // 1. Raw-byte echo loopback server capturing exact received request bytes
    let captured_req = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let captured_c = Arc::clone(&captured_req);
    let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw_port = raw_listener.local_addr().unwrap().port();
    let raw_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = raw_listener.accept().await {
            let cap = Arc::clone(&captured_c);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let received = buf[..n].to_vec();
                *cap.lock().unwrap() = received.clone();
                if received.windows(12).any(|w| w == b"/interim-100") {
                    let resp = b"HTTP/1.1 100 Continue\r\n\r\n\
HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n\
HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trail: ok\r\n\r\n";
                    let _ = s.write_all(resp).await;
                } else if received.windows(14).any(|w| w == b"/midstream-eof") {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\npartial_body")
                        .await;
                } else if received.windows(10).any(|w| w == b"/bad-chunk") {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nNOTHEX\r\nzzz\r\n")
                        .await;
                } else if received.windows(9).any(|w| w == b"/big-body") {
                    let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\n".to_vec();
                    resp.extend_from_slice(&vec![b'Z'; 200]);
                    let _ = s.write_all(&resp).await;
                } else {
                    let mut resp = b"HTTP/1.1 200 OK\r\nX-Resp-Bin: \xfe\x00\xff\r\nContent-Length: 6\r\nConnection: close\r\n\r\n".to_vec();
                    resp.extend_from_slice(b"\x00\x80\xffOK!");
                    let _ = s.write_all(&resp).await;
                }
            });
        }
    });

    // 1a. Binary request with invalid UTF-8, NUL, duplicate headers, unusual casing, and LF line ending
    // forwarded UNTOUCHED through Proxy + Intercept (raw_base64 / edited=None)!
    ctx.intercept.set_config(true, Some(false), Some(false));
    let mut proxy_client = TcpStream::connect(proxy_addr).await.unwrap();
    let bin_req = format!(
        "POST http://127.0.0.1:{raw_port}/bin HTTP/1.1\r\nHost: 127.0.0.1:{raw_port}\r\nX-Dup: 1\r\nX-Dup: 2\r\nX-Bin: "
    );
    let mut full_bin_req = bin_req.into_bytes();
    full_bin_req.extend_from_slice(b"\xff\x00\xfe\nProxy-Authorization: Basic ZmFiaWFuOnQx\r\nContent-Length: 5\r\nConnection: close\r\n\r\n\x00\x80\xffab");
    proxy_client.write_all(&full_bin_req).await.unwrap();

    // Wait for intercept hold, then forward untouched (None) -> byte-exact passthrough!
    let held = loop {
        let items = ctx.intercept.list_pending(&project_id);
        if !items.is_empty() {
            break items[0].clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    ctx.intercept.forward(&held.id, None, true).unwrap();

    let mut resp_buf = Vec::new();
    proxy_client.read_to_end(&mut resp_buf).await.unwrap();
    ctx.intercept.set_config(false, Some(false), Some(false));

    // Verify exact transmitted request at upstream preserved invalid UTF-8, NUL, duplicate headers, and lone LF,
    // while recording hop transforms & exact original client request!
    let up_req = captured_req.lock().unwrap().clone();
    assert!(up_req.starts_with(b"POST /bin HTTP/1.1\r\n"));
    assert!(up_req.windows(11).any(|w| w == b"X-Bin: \xff\x00\xfe\n"));
    assert!(up_req.ends_with(b"\r\n\r\n\x00\x80\xffab"));
    assert!(!up_req.windows(19).any(|w| w == b"Proxy-Authorization"));
    assert!(resp_buf.ends_with(b"\x00\x80\xffOK!"));

    let bin_ex = store
        .list_exchanges(&project_id, &ExchangeFilter::default())
        .unwrap()
        .into_iter()
        .find(|e| e.path == "/bin")
        .expect("binary exchange logged");
    assert_eq!(bin_ex.attempt_state, "completed");
    assert!(bin_ex
        .transforms
        .contains(&"proxy.absolute_uri_to_origin_form".to_string()));
    assert!(bin_ex
        .transforms
        .contains(&"proxy.strip_proxy_authorization".to_string()));
    let bin_detail = store.get_exchange(&project_id, &bin_ex.id).unwrap().unwrap();
    assert_eq!(bin_detail.req_original_raw, full_bin_req);
    assert_eq!(bin_detail.req_raw, up_req);
    assert_eq!(bin_detail.resp_raw, resp_buf);

    // 2. Interim 100 Continue + 103 Early Hints + chunked trailers preserved through Proxy
    {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{raw_port}/interim-100 HTTP/1.1\r\nHost: 127.0.0.1:{raw_port}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert!(out.starts_with(b"HTTP/1.1 100 Continue\r\n\r\n"));
        assert!(out.windows(24).any(|w| w == b"HTTP/1.1 103 Early Hints"));
        assert!(out.ends_with(b"0\r\nX-Trail: ok\r\n\r\n"));
    }
    let interim_ex = store
        .list_exchanges(&project_id, &ExchangeFilter::default())
        .unwrap()
        .into_iter()
        .find(|e| e.path == "/interim-100")
        .expect("interim exchange logged");
    let interim_detail = store.get_exchange(&project_id, &interim_ex.id).unwrap().unwrap();
    assert_eq!(interim_detail.summary.attempt_state, "completed");
    assert_eq!(interim_detail.interim_responses_raw.len(), 2);
    assert!(interim_detail
        .summary
        .transforms
        .contains(&"wire.interim_responses:2".to_string()));
    assert!(interim_detail
        .summary
        .transforms
        .contains(&"wire.chunked_trailers:1".to_string()));

    // 3. Fault injection: midstream EOF -> recorded as incomplete with partial body retained!
    let eof_out = send_raw_request(
        store.clone(),
        ctx.events.clone(),
        ReplayRequestParams {
            project_id: project_id.clone(),
            target_host: "127.0.0.1".into(),
            target_port: raw_port,
            use_tls: false,
            raw_request: format!(
                "GET /midstream-eof HTTP/1.1\r\nHost: 127.0.0.1:{raw_port}\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
            parent_exchange_id: None,
            run_passive: false,
            connect_ip: None,
            sni_override: None,
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id: None,
            protected_fields: Vec::new(),
        },
    )
    .await;
    assert_eq!(eof_out.exchange.attempt_state, "incomplete");
    assert_eq!(eof_out.exchange.failure_stage, "eof");
    assert!(eof_out.raw_response.ends_with(b"partial_body"));

    // 4. Fault injection: malformed chunked framing -> recorded as failed with framing stage!
    let bad_chunk_out = send_raw_request(
        store.clone(),
        ctx.events.clone(),
        ReplayRequestParams {
            project_id: project_id.clone(),
            target_host: "127.0.0.1".into(),
            target_port: raw_port,
            use_tls: false,
            raw_request: format!(
                "GET /bad-chunk HTTP/1.1\r\nHost: 127.0.0.1:{raw_port}\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
            parent_exchange_id: None,
            run_passive: false,
            connect_ip: None,
            sni_override: None,
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id: None,
            protected_fields: Vec::new(),
        },
    )
    .await;
    assert_eq!(bad_chunk_out.exchange.attempt_state, "failed");
    assert_eq!(bad_chunk_out.exchange.failure_stage, "framing");
    assert!(bad_chunk_out.raw_response.windows(6).any(|w| w == b"NOTHEX"));

    // 5. Fault injection: configurable body limit truncation -> recorded as truncated (never silent complete!)
    let trunc_out = send_raw_request_with_limits(
        store.clone(),
        ctx.events.clone(),
        ReplayRequestParams {
            project_id: project_id.clone(),
            target_host: "127.0.0.1".into(),
            target_port: raw_port,
            use_tls: false,
            raw_request: format!(
                "GET /big-body HTTP/1.1\r\nHost: 127.0.0.1:{raw_port}\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
            parent_exchange_id: None,
            run_passive: false,
            connect_ip: None,
            sni_override: None,
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id: None,
            protected_fields: Vec::new(),
        },
        WireReadLimits {
            max_header_bytes: 4096,
            max_body_bytes: 32,
            max_interim_responses: 4,
        },
    )
    .await;
    assert_eq!(trunc_out.exchange.attempt_state, "truncated");
    assert_eq!(trunc_out.exchange.failure_stage, "limit");
    assert!(trunc_out.exchange.truncated);
    assert!(trunc_out.raw_response.ends_with(&vec![b'Z'; 32]));

    // 6. Fault injection: upstream TLS handshake failure against plain-TCP server through Proxy -> logged!
    {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{raw_port} HTTP/1.1\r\nHost: 127.0.0.1:{raw_port}\r\n\r\n"
        );
        s.write_all(connect_req.as_bytes()).await.unwrap();
        let mut resp_line = vec![0u8; 64];
        let _ = s.read(&mut resp_line).await.unwrap();

        // Establish valid MITM TLS with proxy using Spidertron's CA, then send HTTPS GET to plain-TCP upstream
        let mut root_store = rustls::RootCertStore::empty();
        root_store
            .add(rustls::pki_types::CertificateDer::from(
                ctx.ca.cert_der().to_vec(),
            ))
            .unwrap();
        let client_tls_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls_cfg));
        let sn = rustls::pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let mut tls_s = connector.connect(sn, s).await.unwrap();
        let req = format!(
            "GET /tls-fail HTTP/1.1\r\nHost: 127.0.0.1:{raw_port}\r\nConnection: close\r\n\r\n"
        );
        tls_s.write_all(req.as_bytes()).await.unwrap();
        let mut err_buf = Vec::new();
        let _ = tls_s.read_to_end(&mut err_buf).await;
    }
    let tls_fail_ex = store
        .list_exchanges(&project_id, &ExchangeFilter::default())
        .unwrap()
        .into_iter()
        .find(|e| e.path == "/tls-fail")
        .expect("upstream TLS failure must be logged in exchanges");
    assert_eq!(tls_fail_ex.attempt_state, "failed");
    assert_eq!(tls_fail_ex.failure_stage, "upstream_tls");

    // 7. Fault injection: storage failure on invalid project_id -> must NOT panic in send_raw_request!
    let store_fail = send_raw_request(
        store.clone(),
        ctx.events.clone(),
        ReplayRequestParams {
            project_id: "nonexistent-project-id".into(),
            target_host: "127.0.0.1".into(),
            target_port: raw_port,
            use_tls: false,
            raw_request: format!(
                "GET /storage-fail HTTP/1.1\r\nHost: 127.0.0.1:{raw_port}\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
            parent_exchange_id: None,
            run_passive: false,
            connect_ip: None,
            sni_override: None,
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id: None,
            protected_fields: Vec::new(),
        },
    )
    .await;
    assert_eq!(store_fail.exchange.attempt_state, "failed");
    assert_eq!(store_fail.exchange.failure_stage, "storage");
    assert!(store_fail.error_text.contains("storage persist failed"));

    raw_srv.abort();
    proxy.shutdown();
}

#[tokio::test]
async fn par02_shared_routing_dns_sni_socks5_https_proxy_passthrough_mtls_and_listeners() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair, KeyUsagePurpose, SanType,
    };
    use rustls::pki_types::CertificateDer;
    use rustls::server::WebPkiClientVerifier;
    use rustls::{RootCertStore, ServerConfig};
    use spidertron_core::routing::{
        DnsOverride, ListenerSpec, MtlsClientProfile, ProxyAuthMode, RouteRule, RoutingConfig,
        TlsPassThroughRule, TlsTrustPolicy, UpstreamKind,
    };
    use spidertron_proxy::{save_project_routing_config, AutomateRunner, StartFuzzRequest, WireReadLimits};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio_rustls::TlsAcceptor;

    spidertron_proxy::ca::ensure_crypto_provider();

    // --- Helper: generate a test CA + signed leaf (server or client) ---
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "PAR-02 Test Root CA");
    ca_params.distinguished_name = ca_dn;
    let test_ca_key = KeyPair::generate().unwrap();
    let test_ca_cert = ca_params.self_signed(&test_ca_key).unwrap();
    let test_ca_pem = test_ca_cert.pem();

    let sign_leaf = |dns_names: &[&str], eku: ExtendedKeyUsagePurpose| -> (Vec<u8>, String, String) {
        let mut p = CertificateParams::default();
        p.is_ca = IsCa::NoCa;
        p.extended_key_usages = vec![eku];
        p.subject_alt_names = dns_names
            .iter()
            .map(|n| SanType::DnsName((*n).to_string().try_into().unwrap()))
            .collect();
        let k = KeyPair::generate().unwrap();
        let c = p.signed_by(&k, &test_ca_cert, &test_ca_key).unwrap();
        (c.der().to_vec(), c.pem(), k.serialize_pem())
    };

    let (srv_der, _srv_pem, srv_key_pem) = sign_leaf(
        &[
            "sni-host.local",
            "mtls.local",
            "other.local",
            "opaque.local",
            "proxy-tls.local",
        ],
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (_cli_der, cli_cert_pem, cli_key_pem) =
        sign_leaf(&["client.mtls.local"], ExtendedKeyUsagePurpose::ClientAuth);

    // Build TLS server accepting optional client cert (so we can observe BOTH mTLS presence AND absence!).
    let mut client_roots = RootCertStore::empty();
    client_roots
        .add(CertificateDer::from(test_ca_cert.der().to_vec()))
        .unwrap();
    let client_verifier = WebPkiClientVerifier::builder(Arc::new(client_roots))
        .allow_unauthenticated()
        .build()
        .unwrap();
    let srv_key_der = rustls_pemfile::private_key(&mut std::io::Cursor::new(srv_key_pem.as_bytes()))
        .unwrap()
        .unwrap();
    let tls_srv_cfg = Arc::new(
        ServerConfig::builder()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(
                vec![
                    CertificateDer::from(srv_der.clone()),
                    CertificateDer::from(test_ca_cert.der().to_vec()),
                ],
                srv_key_der,
            )
            .unwrap(),
    );

    // 1. Loopback HTTPS server echoing observed SNI, Host header, and client-cert count!
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_port = tls_listener.local_addr().unwrap().port();
    let tls_srv_cfg_c = Arc::clone(&tls_srv_cfg);
    let tls_srv = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(tls_srv_cfg_c);
        while let Ok((tcp, _)) = tls_listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut s) = acc.accept(tcp).await else {
                    return;
                };
                let sni = s
                    .get_ref()
                    .1
                    .server_name()
                    .unwrap_or("")
                    .to_string();
                let client_certs = s
                    .get_ref()
                    .1
                    .peer_certificates()
                    .map(|c| c.len())
                    .unwrap_or(0);
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let host_hdr = req_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.eq_ignore_ascii_case("host") {
                            Some(v.trim().to_string())
                        } else {
                            None
                        }
                    })
                    .unwrap_or_default();
                let body = format!("sni={sni};host={host_hdr};client_certs={client_certs}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
            });
        }
    });

    // 2. Plain HTTP echo target (also used for SOCKS5/HTTP proxy/HTTPS proxy/Redirect listener tests)
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let http_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = http_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let body = format!("plain_ok:{req_line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 3. Loopback Authenticated HTTP CONNECT upstream proxy (also serves TLS-to-proxy on a second port!)
    let auth_hits = Arc::new(AtomicUsize::new(0));
    let expected_basic = format!("Basic {}", STANDARD.encode("puser:ppass"));
    let http_proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_proxy_port = http_proxy_listener.local_addr().unwrap().port();
    let auth_hits_c = Arc::clone(&auth_hits);
    let expected_basic_c = expected_basic.clone();
    let http_proxy_srv = tokio::spawn(async move {
        while let Ok((mut c, _)) = http_proxy_listener.accept().await {
            let hits = Arc::clone(&auth_hits_c);
            let exp = expected_basic_c.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                let n = c.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if !req.contains(&format!("Proxy-Authorization: {exp}")) {
                    let _ = c
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let Ok(mut up) = TcpStream::connect(target).await else {
                    let _ = c
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let _ = c
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
            });
        }
    });

    // 4. Loopback TLS-to-HTTPS upstream proxy (encrypted outer tunnel!)
    let https_proxy_hits = Arc::new(AtomicUsize::new(0));
    let https_proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_proxy_port = https_proxy_listener.local_addr().unwrap().port();
    let https_proxy_hits_c = Arc::clone(&https_proxy_hits);
    let https_proxy_key = rustls_pemfile::private_key(&mut std::io::Cursor::new(srv_key_pem.as_bytes()))
        .unwrap()
        .unwrap();
    let https_proxy_tls_cfg = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    CertificateDer::from(srv_der.clone()),
                    CertificateDer::from(test_ca_cert.der().to_vec()),
                ],
                https_proxy_key,
            )
            .unwrap(),
    );
    let https_proxy_srv = tokio::spawn(async move {
        let acc = TlsAcceptor::from(https_proxy_tls_cfg);
        while let Ok((tcp, _)) = https_proxy_listener.accept().await {
            let acc_c = acc.clone();
            let hits = Arc::clone(&https_proxy_hits_c);
            tokio::spawn(async move {
                let Ok(mut c) = acc_c.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 2048];
                let n = c.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let Ok(mut up) = TcpStream::connect(target).await else {
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let _ = c
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
            });
        }
    });

    // 5. Loopback Authenticated SOCKS5 proxy supporting remote DNS (`ATYP=0x03`)!
    let socks_hits = Arc::new(AtomicUsize::new(0));
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let socks_hits_c = Arc::clone(&socks_hits);
    let socks_srv = tokio::spawn(async move {
        while let Ok((mut c, _)) = socks_listener.accept().await {
            let hits = Arc::clone(&socks_hits_c);
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if c.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if c.read_exact(&mut methods).await.is_err() {
                    return;
                }
                // Select RFC 1929 username/password (0x02)
                if !methods.contains(&0x02) {
                    let _ = c.write_all(&[0x05, 0xff]).await;
                    return;
                }
                let _ = c.write_all(&[0x05, 0x02]).await;

                // Read RFC 1929 auth
                let mut ah = [0u8; 2];
                if c.read_exact(&mut ah).await.is_err() {
                    return;
                }
                let mut u = vec![0u8; ah[1] as usize];
                let _ = c.read_exact(&mut u).await;
                let mut pl = [0u8; 1];
                let _ = c.read_exact(&mut pl).await;
                let mut p = vec![0u8; pl[0] as usize];
                let _ = c.read_exact(&mut p).await;
                if u != b"suser" || p != b"spass" {
                    let _ = c.write_all(&[0x01, 0x01]).await;
                    return;
                }
                let _ = c.write_all(&[0x01, 0x00]).await;

                // Read CONNECT request
                let mut req = [0u8; 4];
                if c.read_exact(&mut req).await.is_err() || req[1] != 0x01 {
                    return;
                }
                let target_host = match req[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let _ = c.read_exact(&mut ip).await;
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    0x03 => {
                        let mut dlen = [0u8; 1];
                        let _ = c.read_exact(&mut dlen).await;
                        let mut d = vec![0u8; dlen[0] as usize];
                        let _ = c.read_exact(&mut d).await;
                        // Remote DNS resolution inside SOCKS5 server: map virtual `.socks.local` -> 127.0.0.1!
                        let name = String::from_utf8_lossy(&d).to_string();
                        if name.ends_with(".socks.local") {
                            "127.0.0.1".to_string()
                        } else {
                            name
                        }
                    }
                    _ => return,
                };
                let mut port_b = [0u8; 2];
                let _ = c.read_exact(&mut port_b).await;
                let target_port = u16::from_be_bytes(port_b);

                let Ok(mut up) = TcpStream::connect((target_host.as_str(), target_port)).await else {
                    let _ = c.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let _ = c
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
            });
        }
    });

    // 6. Stalling loopback server for timeout deadline test
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_port = stall_listener.local_addr().unwrap().port();
    let stall_srv = tokio::spawn(async move {
        while let Ok((s, _)) = stall_listener.accept().await {
            tokio::spawn(async move {
                let _hold_open = s;
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            });
        }
    });

    // Boot Spidertron ProxyContext + primary proxy server
    let store: Arc<dyn ProjectStore> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let proj = store.create_project("par02-proj", "", "test").unwrap();
    let pid = proj.id.clone();
    let ca = Arc::new(CertificateAuthority::load_or_create(store.as_ref()).unwrap());
    let (events, _) = broadcast::channel::<NodeEvent>(256);
    let intercept = Arc::new(InterceptController::new(events.clone()));
    let ctx = Arc::new(ProxyContext {
        store: Arc::clone(&store),
        ca,
        intercept,
        events: events.clone(),
        ws_registry: Arc::new(WsActiveRegistry::default()),
        active_project_id: RwLock::new(pid.clone()),
        active_task_id: RwLock::new(None),
        default_actor_name: RwLock::new("fabian".into()),
        upstream_proxy: RwLock::new(None),
        wire_limits: RwLock::new(WireReadLimits::default()),
        credential_resolver: RwLock::new(None),
    });
    let proxy = ProxyServer::start("127.0.0.1:0", Arc::clone(&ctx))
        .await
        .unwrap();
    let proxy_addr = proxy.local_addr();

    // --- TEST A: Target TLS verification rejection (before adding custom CA) ---
    let strict_no_ca = RoutingConfig {
        dns_overrides: vec![
            DnsOverride {
                host_pattern: "mtls.local".into(),
                connect_ip: "127.0.0.1".into(),
                enabled: true,
            },
            DnsOverride {
                host_pattern: "other.local".into(),
                connect_ip: "127.0.0.1".into(),
                enabled: true,
            },
            DnsOverride {
                host_pattern: "opaque.local".into(),
                connect_ip: "127.0.0.1".into(),
                enabled: true,
            },
        ],
        tls_trust: TlsTrustPolicy {
            verify_upstream_certs: true,
            custom_ca_pems: Vec::new(),
        },
        ..Default::default()
    };
    save_project_routing_config(store.as_ref(), &pid, &strict_no_ca).unwrap();

    let untrusted_out = send_raw_request(
        Arc::clone(&store),
        events.clone(),
        ReplayRequestParams {
            project_id: pid.clone(),
            target_host: "mtls.local".into(),
            target_port: tls_port,
            use_tls: true,
            raw_request: b"GET /untrusted HTTP/1.1\r\nHost: mtls.local\r\nConnection: close\r\n\r\n".to_vec(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
            parent_exchange_id: None,
            run_passive: false,
            connect_ip: None,
            sni_override: None,
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id: None,
            protected_fields: Vec::new(),
        },
    )
    .await;
    assert_eq!(untrusted_out.exchange.attempt_state, "failed");
    assert_eq!(untrusted_out.exchange.failure_stage, "upstream_tls");

    // --- TEST B: Distinct connect IP, Host header, SNI + Custom CA trust + Host-scoped mTLS (no cross-host leak!) ---
    let full_routing = RoutingConfig {
        routes: vec![
            RouteRule {
                id: "auth-http".into(),
                name: "auth-http-proxy".into(),
                enabled: true,
                priority: 10,
                host_pattern: "via-http.local".into(),
                port: None,
                kind: UpstreamKind::HttpProxy,
                proxy_host: Some("127.0.0.1".into()),
                proxy_port: Some(http_proxy_port),
                proxy_auth_mode: ProxyAuthMode::Basic,
                proxy_username: Some("puser".into()),
                proxy_password: Some("ppass".into()),
                proxy_verify_tls: false,
                remote_dns: true,
            },
            RouteRule {
                id: "https-up".into(),
                name: "tls-to-proxy".into(),
                enabled: true,
                priority: 10,
                host_pattern: "via-https-proxy.local".into(),
                port: None,
                kind: UpstreamKind::HttpsProxy,
                proxy_host: Some("127.0.0.1".into()),
                proxy_port: Some(https_proxy_port),
                proxy_auth_mode: ProxyAuthMode::None,
                proxy_username: None,
                proxy_password: None,
                proxy_verify_tls: false,
                remote_dns: true,
            },
            RouteRule {
                id: "socks5-up".into(),
                name: "auth-socks5".into(),
                enabled: true,
                priority: 10,
                host_pattern: "*.socks.local".into(),
                port: None,
                kind: UpstreamKind::Socks5,
                proxy_host: Some("127.0.0.1".into()),
                proxy_port: Some(socks_port),
                proxy_auth_mode: ProxyAuthMode::Basic,
                proxy_username: Some("suser".into()),
                proxy_password: Some("spass".into()),
                proxy_verify_tls: false,
                remote_dns: true,
            },
        ],
        dns_overrides: vec![
            DnsOverride {
                host_pattern: "mtls.local".into(),
                connect_ip: "127.0.0.1".into(),
                enabled: true,
            },
            DnsOverride {
                host_pattern: "other.local".into(),
                connect_ip: "127.0.0.1".into(),
                enabled: true,
            },
            DnsOverride {
                host_pattern: "opaque.local".into(),
                connect_ip: "127.0.0.1".into(),
                enabled: true,
            },
            DnsOverride {
                host_pattern: "via-http.local".into(),
                connect_ip: "127.0.0.1".into(),
                enabled: true,
            },
            DnsOverride {
                host_pattern: "via-https-proxy.local".into(),
                connect_ip: "127.0.0.1".into(),
                enabled: true,
            },
        ],
        tls_passthrough: vec![TlsPassThroughRule {
            host_pattern: "opaque.local".into(),
            port: None,
            enabled: true,
        }],
        mtls_profiles: vec![MtlsClientProfile {
            id: "mtls-1".into(),
            name: "mtls-only".into(),
            host_pattern: "mtls.local".into(),
            port: None,
            enabled: true,
            cert_pem: cli_cert_pem,
            key_pem: cli_key_pem,
        }],
        tls_trust: TlsTrustPolicy {
            verify_upstream_certs: true,
            custom_ca_pems: vec![test_ca_pem.clone()],
        },
        io_timeout_ms: 400,
        ..Default::default()
    };
    save_project_routing_config(store.as_ref(), &pid, &full_routing).unwrap();

    // B1: Distinct connect_ip ("127.0.0.1"), Host ("header-host.local"), and SNI ("sni-host.local")!
    let split_out = send_raw_request(
        Arc::clone(&store),
        events.clone(),
        ReplayRequestParams {
            project_id: pid.clone(),
            target_host: "other.local".into(),
            target_port: tls_port,
            use_tls: true,
            raw_request: b"GET /split HTTP/1.1\r\nHost: header-host.local\r\nConnection: close\r\n\r\n".to_vec(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
            parent_exchange_id: None,
            run_passive: false,
            connect_ip: Some("127.0.0.1".into()),
            sni_override: Some("sni-host.local".into()),
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id: None,
            protected_fields: Vec::new(),
        },
    )
    .await;
    assert_eq!(split_out.exchange.status_code, Some(200), "err={}", split_out.error_text);
    let split_body = String::from_utf8_lossy(&split_out.raw_response);
    assert!(split_body.contains("sni=sni-host.local;host=header-host.local;client_certs=0"), "body={split_body}");

    // B2: Host-scoped mTLS sends client cert ONLY to `mtls.local`!
    let mtls_out = send_raw_request(
        Arc::clone(&store),
        events.clone(),
        ReplayRequestParams {
            project_id: pid.clone(),
            target_host: "mtls.local".into(),
            target_port: tls_port,
            use_tls: true,
            raw_request: b"GET /mtls HTTP/1.1\r\nHost: mtls.local\r\nConnection: close\r\n\r\n".to_vec(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
            parent_exchange_id: None,
            run_passive: false,
            connect_ip: None,
            sni_override: None,
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id: None,
            protected_fields: Vec::new(),
        },
    )
    .await;
    assert_eq!(mtls_out.exchange.status_code, Some(200), "err={}", mtls_out.error_text);
    let mtls_body = String::from_utf8_lossy(&mtls_out.raw_response);
    assert!(mtls_body.contains("sni=mtls.local;host=mtls.local;client_certs=1"), "body={mtls_body}");
    assert!(mtls_out.exchange.transforms.contains(&"tls.mtls:mtls-only".to_string()));

    // --- TEST C: Every request-generating tool follows the shared routes (HTTP Auth Proxy, HTTPS Proxy, SOCKS5 Remote DNS) ---
    // C1: Replay -> Auth HTTP CONNECT proxy
    let via_http_out = send_raw_request(
        Arc::clone(&store),
        events.clone(),
        ReplayRequestParams {
            project_id: pid.clone(),
            target_host: "via-http.local".into(),
            target_port: http_port,
            use_tls: false,
            raw_request: b"GET /from-replay HTTP/1.1\r\nHost: via-http.local\r\nConnection: close\r\n\r\n".to_vec(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
            parent_exchange_id: None,
            run_passive: false,
            connect_ip: None,
            sni_override: None,
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id: None,
            protected_fields: Vec::new(),
        },
    )
    .await;
    assert_eq!(via_http_out.exchange.status_code, Some(200), "err={}", via_http_out.error_text);
    assert_eq!(auth_hits.load(Ordering::SeqCst), 1);

    // C2: Proxy -> same Auth HTTP CONNECT proxy!
    {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!("GET http://via-http.local:{http_port}/from-proxy HTTP/1.1\r\nHost: via-http.local:{http_port}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp).await;
        assert!(String::from_utf8_lossy(&resp).contains("plain_ok:GET /from-proxy"));
    }
    assert_eq!(auth_hits.load(Ordering::SeqCst), 2, "Proxy must follow the exact same project route");

    // C3: Automate/Fuzzer -> TLS-to-HTTPS upstream proxy!
    let runner = Arc::new(AutomateRunner::new());
    let fjob = runner
        .start_job(
            Arc::clone(&store),
            events.clone(),
            StartFuzzRequest {
                project_id: pid.clone(),
                name: "route-fuzz".into(),
                target_host: "via-https-proxy.local".into(),
                target_port: http_port,
                use_tls: false,
                attack_mode: spidertron_core::fuzzer::AttackMode::Sniper,
                template_raw: "GET /fuzz/§p§ HTTP/1.1\r\nHost: via-https-proxy.local\r\nConnection: close\r\n\r\n"
                    .as_bytes()
                    .to_vec(),
                payload_sets: vec![vec!["one".into(), "two".into()]],
                grep_pattern: "plain_ok".into(),
                concurrency: 2,
                delay_ms: 0,
                auto_content_length: false,
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
                session_id: None,
                pool_id: None,
                require_in_scope: false,
            },
        )
        .unwrap();
    for _ in 0..60 {
        let jobs = store.list_fuzz_jobs(&pid).unwrap();
        if jobs.iter().find(|j| j.id == fjob.id).unwrap().status != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(https_proxy_hits.load(Ordering::SeqCst), 2, "Automate must follow the TLS-to-HTTPS upstream proxy route");

    // C4: Replay -> Authenticated SOCKS5 proxy with remote DNS resolution (`app.socks.local` is unresolvable locally!)
    let socks_out = send_raw_request(
        Arc::clone(&store),
        events.clone(),
        ReplayRequestParams {
            project_id: pid.clone(),
            target_host: "app.socks.local".into(),
            target_port: http_port,
            use_tls: false,
            raw_request: b"GET /via-socks5 HTTP/1.1\r\nHost: app.socks.local\r\nConnection: close\r\n\r\n".to_vec(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
            parent_exchange_id: None,
            run_passive: false,
            connect_ip: None,
            sni_override: None,
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id: None,
            protected_fields: Vec::new(),
        },
    )
    .await;
    assert_eq!(socks_out.exchange.status_code, Some(200), "err={}", socks_out.error_text);
    assert_eq!(socks_hits.load(Ordering::SeqCst), 1);
    assert!(String::from_utf8_lossy(&socks_out.raw_response).contains("plain_ok:GET /via-socks5"));

    // --- TEST D: Selective TLS Pass-Through labeled as opaque (client sees real origin cert, NOT MITM CA!) ---
    {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let creq = format!("CONNECT opaque.local:{tls_port} HTTP/1.1\r\nHost: opaque.local:{tls_port}\r\n\r\n");
        s.write_all(creq.as_bytes()).await.unwrap();
        let mut line = vec![0u8; 64];
        let n = s.read(&mut line).await.unwrap();
        assert!(String::from_utf8_lossy(&line[..n]).contains("200 Connection Established"));

        // Trust ONLY `test_ca_cert` (NOT Spidertron's MITM CA!) — succeeds ONLY if proxy truly passed TLS through!
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(test_ca_cert.der().to_vec()))
            .unwrap();
        let cli_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let sn = rustls::pki_types::ServerName::try_from("opaque.local".to_string()).unwrap();
        let mut tls_s = tokio_rustls::TlsConnector::from(Arc::new(cli_cfg))
            .connect(sn, s)
            .await
            .expect("TLS pass-through must present origin certificate directly without MITM");
        tls_s
            .write_all(b"GET /secret HTTP/1.1\r\nHost: opaque.local\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        let _ = tls_s.read_to_end(&mut resp).await;
        assert!(String::from_utf8_lossy(&resp).contains("sni=opaque.local"));
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let pt_ex = store
        .list_exchanges(&pid, &ExchangeFilter::default())
        .unwrap()
        .into_iter()
        .find(|e| e.host == "opaque.local")
        .expect("pass-through tunnel must be recorded");
    assert_eq!(pt_ex.attempt_state, "passthrough");
    assert!(pt_ex.transforms.contains(&"tls.passthrough_opaque".to_string()));
    assert_eq!(pt_ex.req_len, 0, "opaque pass-through must not pretend to have captured plaintext HTTP");
    assert_eq!(pt_ex.resp_len, 0);

    // --- TEST E: Additional Redirect / Invisible Listener for non-proxy-aware clients ---
    let redir_listener = ProxyServer::start_with_spec(
        ListenerSpec {
            id: "redir-1".into(),
            name: "Invisible HTTP Redirect".into(),
            listen_addr: "127.0.0.1:0".into(),
            invisible_mode: true,
            redirect_host: Some("127.0.0.1".into()),
            redirect_port: Some(http_port),
            redirect_tls: Some(false),
        },
        Arc::clone(&ctx),
    )
    .await
    .unwrap();
    {
        let mut s = TcpStream::connect(redir_listener.local_addr()).await.unwrap();
        s.write_all(b"GET /non-proxy-client HTTP/1.1\r\nHost: legacy.local\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp).await;
        assert!(String::from_utf8_lossy(&resp).contains("plain_ok:GET /non-proxy-client"));
    }
    redir_listener.shutdown();

    // --- TEST F: IO Deadline timeout recorded cleanly ---
    let timeout_out = send_raw_request(
        Arc::clone(&store),
        events.clone(),
        ReplayRequestParams {
            project_id: pid.clone(),
            target_host: "127.0.0.1".into(),
            target_port: stall_port,
            use_tls: false,
            raw_request: b"GET /stall HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".to_vec(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
            parent_exchange_id: None,
            run_passive: false,
            connect_ip: None,
            sni_override: None,
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id: None,
            protected_fields: Vec::new(),
        },
    )
    .await;
    assert_eq!(timeout_out.exchange.attempt_state, "failed");
    assert_eq!(timeout_out.exchange.failure_stage, "timeout");

    tls_srv.abort();
    http_srv.abort();
    http_proxy_srv.abort();
    https_proxy_srv.abort();
    socks_srv.abort();
    stall_srv.abort();
    proxy.shutdown();
}

#[tokio::test]
async fn par03_http2_dual_leg_multiplex_trailers_resets_raw_frames_and_live_sse_streaming() {
    use bytes::Bytes;
    use h2::Reason;
    use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, Version};
    use rcgen::{CertificateParams, KeyPair, SanType};
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, RootCertStore, ServerConfig};
    use spidertron_core::routing::{HttpProtocolPolicy, ProtocolOverride, RoutingConfig};
    use spidertron_proxy::{save_project_routing_config, WireReadLimits};
    use tokio::sync::Notify;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    spidertron_proxy::ca::ensure_crypto_provider();

    // Generate self-signed cert for loopback H2 & H1 TLS servers
    let mut cert_p = CertificateParams::default();
    cert_p.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = cert_p.self_signed(&srv_key).unwrap();
    let cert_chain = vec![CertificateDer::from(srv_cert.der().to_vec())];
    let key_der_bytes = srv_key.serialize_der();

    // 1. Loopback TLS ALPN `h2` origin server (supports multiplexing, trailers, RST_STREAM, GOAWAY, and barrier-synced streaming!)
    let mut h2_tls_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            cert_chain.clone(),
            rustls::pki_types::PrivateKeyDer::try_from(key_der_bytes.clone()).unwrap(),
        )
        .unwrap();
    h2_tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let h2_acceptor = TlsAcceptor::from(Arc::new(h2_tls_cfg));
    let h2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_port = h2_listener.local_addr().unwrap().port();
    let h2_stream_gate = Arc::new(Notify::new());
    let h2_stream_gate_srv = Arc::clone(&h2_stream_gate);
    let h2_srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = h2_listener.accept().await {
            let acc = h2_acceptor.clone();
            let gate = Arc::clone(&h2_stream_gate_srv);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let path = req.uri().path().to_string();
                    if path == "/goaway" {
                        conn.graceful_shutdown();
                        respond.send_reset(Reason::ENHANCE_YOUR_CALM);
                        break;
                    }
                    let gate_c = Arc::clone(&gate);
                    tokio::spawn(async move {
                        match path.as_str() {
                            "/multi/1" | "/multi/2" => {
                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .version(Version::HTTP_2)
                                    .header("x-origin-proto", "h2")
                                    .body(())
                                    .unwrap();
                                if let Ok(mut ss) = respond.send_response(resp, false) {
                                    let _ = ss.send_data(Bytes::from(format!("ok:{path}")), true);
                                }
                            }
                            "/trailers" => {
                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .version(Version::HTTP_2)
                                    .header("content-type", "text/plain")
                                    .body(())
                                    .unwrap();
                                if let Ok(mut ss) = respond.send_response(resp, false) {
                                    let _ = ss.send_data(Bytes::from("body-with-trailers"), false);
                                    let mut tr = HeaderMap::new();
                                    tr.insert("x-trailer-sig", HeaderValue::from_static("verified"));
                                    let _ = ss.send_trailers(tr);
                                }
                            }
                            "/reset" => {
                                respond.send_reset(Reason::CANCEL);
                            }
                            "/stream-h2" => {
                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .version(Version::HTTP_2)
                                    .header("content-type", "text/event-stream")
                                    .body(())
                                    .unwrap();
                                if let Ok(mut ss) = respond.send_response(resp, false) {
                                    let _ = ss.send_data(Bytes::from("data: h2-chunk-1\n\n"), false);
                                    // Wait until client actually receives chunk 1 before sending chunk 2 & EOF!
                                    gate_c.notified().await;
                                    let _ = ss.send_data(Bytes::from("data: h2-chunk-2\n\n"), true);
                                }
                            }
                            _ => {
                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .version(Version::HTTP_2)
                                    .body(())
                                    .unwrap();
                                if let Ok(mut ss) = respond.send_response(resp, false) {
                                    let _ = ss.send_data(Bytes::from("h2-default"), true);
                                }
                            }
                        }
                    });
                }
            });
        }
    });

    // 2. Loopback TLS ALPN `http/1.1`-only server (for H2 -> HTTP/1.1 downgrade & policy refusal tests)
    let mut h1_tls_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            cert_chain,
            rustls::pki_types::PrivateKeyDer::try_from(key_der_bytes).unwrap(),
        )
        .unwrap();
    h1_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let h1_acceptor = TlsAcceptor::from(Arc::new(h1_tls_cfg));
    let h1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h1_port = h1_listener.local_addr().unwrap().port();
    let h1_srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = h1_listener.accept().await {
            let acc = h1_acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 2048];
                let _ = tls.read(&mut buf).await;
                let body = "origin-http1-only";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.flush().await;
            });
        }
    });

    // 3. Loopback plaintext `h2c` server (tests Replay `ProtocolOverride::H2c` + raw H2 duplicate-pseudoheader research!)
    let h2c_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2c_port = h2c_listener.local_addr().unwrap().port();
    let h2c_srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = h2c_listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut conn) = h2::server::handshake(tcp).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let p = req.uri().path().to_string();
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .version(Version::HTTP_2)
                        .body(())
                        .unwrap();
                    if let Ok(mut ss) = respond.send_response(resp, false) {
                        let _ = ss.send_data(Bytes::from(format!("h2c_ok:{p}")), true);
                    }
                }
            });
        }
    });

    // 4. Loopback HTTP/1.1 SSE server with synchronization barrier proving live delivery BEFORE EOF!
    let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sse_port = sse_listener.local_addr().unwrap().port();
    let sse_gate = Arc::new(Notify::new());
    let sse_gate_srv = Arc::clone(&sse_gate);
    let sse_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = sse_listener.accept().await {
            let gate = Arc::clone(&sse_gate_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\ndata: sse-first\n\n")
                    .await;
                let _ = s.flush().await;
                // Block until client receives `sse-first` before sending `sse-second` & closing!
                gate.notified().await;
                let _ = s.write_all(b"data: sse-second\n\n").await;
                let _ = s.flush().await;
            });
        }
    });

    // Start Spidertron MITM proxy
    let store: Arc<dyn ProjectStore> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let proj = store.create_project("par03-proj", "", "test").unwrap();
    let pid = proj.id.clone();
    let ca = Arc::new(CertificateAuthority::load_or_create(store.as_ref()).unwrap());
    let (events, _) = broadcast::channel::<NodeEvent>(256);
    let intercept = Arc::new(InterceptController::new(events.clone()));
    let ctx = Arc::new(ProxyContext {
        store: Arc::clone(&store),
        ca: Arc::clone(&ca),
        intercept,
        events: events.clone(),
        ws_registry: Arc::new(WsActiveRegistry::default()),
        active_project_id: RwLock::new(pid.clone()),
        active_task_id: RwLock::new(None),
        default_actor_name: RwLock::new("fabian".into()),
        upstream_proxy: RwLock::new(None),
        wire_limits: RwLock::new(WireReadLimits::default()),
        credential_resolver: RwLock::new(None),
    });
    let proxy = ProxyServer::start("127.0.0.1:0", Arc::clone(&ctx))
        .await
        .unwrap();
    let proxy_addr = proxy.local_addr();

    // Helper: open CONNECT tunnel to `target_port` and negotiate TLS with Spidertron MITM CA + requested client ALPN
    let connect_mitm_tls = |target_port: u16, alpn: Vec<Vec<u8>>| {
        let ca_der = ca.cert_der();
        async move {
            let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
            let creq = format!(
                "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
            );
            tcp.write_all(creq.as_bytes()).await.unwrap();
            let mut resp = vec![0u8; 64];
            let n = tcp.read(&mut resp).await.unwrap();
            assert!(String::from_utf8_lossy(&resp[..n]).contains("200 Connection Established"));

            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(ca_der)).unwrap();
            let mut cfg = ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            cfg.alpn_protocols = alpn;
            let sn = ServerName::try_from("127.0.0.1".to_string()).unwrap();
            TlsConnector::from(Arc::new(cfg)).connect(sn, tcp).await.unwrap()
        }
    };

    // --- TEST 1: Dual-leg H2 <-> H2 with concurrent multiplexing, trailers, live H2 streaming before EOF, and RST_STREAM ---
    {
        let mut ev_rx = events.subscribe();
        let tls = connect_mitm_tls(h2_port, vec![b"h2".to_vec()]).await;
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // Multiplexed concurrent requests on ONE H2 connection
        let r1 = Request::builder()
            .uri(format!("https://127.0.0.1:{h2_port}/multi/1"))
            .body(())
            .unwrap();
        let r2 = Request::builder()
            .uri(format!("https://127.0.0.1:{h2_port}/multi/2"))
            .body(())
            .unwrap();
        let (f1, _) = send_req.send_request(r1, true).unwrap();
        let (f2, _) = send_req.send_request(r2, true).unwrap();
        let (resp1, resp2) = tokio::join!(f1, f2);
        let mut b1 = resp1.unwrap().into_body();
        let mut b2 = resp2.unwrap().into_body();
        let d1 = b1.data().await.unwrap().unwrap();
        let d2 = b2.data().await.unwrap().unwrap();
        assert_eq!(d1, Bytes::from("ok:/multi/1"));
        assert_eq!(d2, Bytes::from("ok:/multi/2"));

        // Trailers over H2 <-> H2
        let r_tr = Request::builder()
            .uri(format!("https://127.0.0.1:{h2_port}/trailers"))
            .body(())
            .unwrap();
        let (f_tr, _) = send_req.send_request(r_tr, true).unwrap();
        let mut b_tr = f_tr.await.unwrap().into_body();
        let d_tr = b_tr.data().await.unwrap().unwrap();
        assert_eq!(d_tr, Bytes::from("body-with-trailers"));
        let tr_map = b_tr.trailers().await.unwrap().expect("H2 trailers must relay end-to-end");
        assert_eq!(tr_map.get("x-trailer-sig").unwrap(), "verified");

        // Live H2 streaming before EOF (barrier proves chunk 1 arrives BEFORE server sends chunk 2!)
        let r_st = Request::builder()
            .uri(format!("https://127.0.0.1:{h2_port}/stream-h2"))
            .body(())
            .unwrap();
        let (f_st, _) = send_req.send_request(r_st, true).unwrap();
        let mut b_st = f_st.await.unwrap().into_body();
        let chunk1 = tokio::time::timeout(std::time::Duration::from_secs(2), b_st.data())
            .await
            .expect("chunk 1 must arrive BEFORE server EOF")
            .unwrap()
            .unwrap();
        assert_eq!(chunk1, Bytes::from("data: h2-chunk-1\n\n"));
        // Release server to send chunk 2 & EOF
        h2_stream_gate.notify_one();
        let chunk2 = b_st.data().await.unwrap().unwrap();
        assert_eq!(chunk2, Bytes::from("data: h2-chunk-2\n\n"));

        // Stream reset (`RST_STREAM`) recorded cleanly
        let r_rst = Request::builder()
            .uri(format!("https://127.0.0.1:{h2_port}/reset"))
            .body(())
            .unwrap();
        let (f_rst, _) = send_req.send_request(r_rst, true).unwrap();
        let rst_err = f_rst.await.unwrap_err();
        assert!(rst_err.is_reset(), "expected H2 reset, got {rst_err}");

        // Verify live StreamChunk event arrived on broadcast bus
        let mut saw_stream_chunk = false;
        while let Ok(ev) = ev_rx.try_recv() {
            if matches!(ev, NodeEvent::StreamChunk { .. }) {
                saw_stream_chunk = true;
            }
        }
        assert!(saw_stream_chunk, "expected NodeEvent::StreamChunk during H2 stream");
    }

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let ex_list = store.list_exchanges(&pid, &ExchangeFilter::default()).unwrap();
    let tr_ex = ex_list.iter().find(|e| e.path == "/trailers").expect("/trailers recorded");
    assert_eq!(tr_ex.http_version, "HTTP/2");
    assert!(tr_ex.transforms.contains(&"protocol.h2_reconstructed_view".to_string()));
    assert!(tr_ex.transforms.contains(&"h2.trailers:1".to_string()));
    let rst_ex = ex_list.iter().find(|e| e.path == "/reset").expect("/reset recorded");
    assert_eq!(rst_ex.attempt_state, "failed");
    assert_eq!(rst_ex.failure_stage, "h2_reset");

    // --- TEST 2: Cross-leg H2 client -> HTTP/1.1 origin (explicit downgrade + refused downgrade policy) ---
    {
        let tls = connect_mitm_tls(h1_port, vec![b"h2".to_vec()]).await;
        let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .uri(format!("https://127.0.0.1:{h1_port}/downgraded"))
            .body(())
            .unwrap();
        let (f, _) = send_req.send_request(req, true).unwrap();
        let mut body = f.await.unwrap().into_body();
        let data = body.data().await.unwrap().unwrap();
        assert_eq!(data, Bytes::from("origin-http1-only"));
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let dg_ex = store
        .list_exchanges(&pid, &ExchangeFilter::default())
        .unwrap()
        .into_iter()
        .find(|e| e.path == "/downgraded")
        .expect("downgraded exchange");
    assert!(dg_ex.transforms.contains(&"h2.downgrade:h2->http/1.1".to_string()));

    // Now set `allow_downgrade = false` -> H2 client to H1-only origin MUST fail with `protocol_policy`!
    save_project_routing_config(
        store.as_ref(),
        &pid,
        &RoutingConfig {
            http_protocol: HttpProtocolPolicy {
                enable_h2_client: true,
                enable_h2_upstream: true,
                allow_downgrade: false,
            },
            ..Default::default()
        },
    )
    .unwrap();
    {
        let tls = connect_mitm_tls(h1_port, vec![b"h2".to_vec()]).await;
        let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .uri(format!("https://127.0.0.1:{h1_port}/no-downgrade"))
            .body(())
            .unwrap();
        let (f, _) = send_req.send_request(req, true).unwrap();
        assert!(f.await.is_err(), "downgrade must be refused when allow_downgrade=false");
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let ndg_ex = store
        .list_exchanges(&pid, &ExchangeFilter::default())
        .unwrap()
        .into_iter()
        .find(|e| e.path == "/no-downgrade")
        .expect("refused downgrade must be recorded");
    assert_eq!(ndg_ex.attempt_state, "failed");
    assert_eq!(ndg_ex.failure_stage, "protocol_policy");

    // Restore default allow_downgrade=true
    save_project_routing_config(store.as_ref(), &pid, &RoutingConfig::default()).unwrap();

    // --- TEST 3: Cross-leg HTTP/1.1 client -> HTTP/2 origin upgrade ---
    {
        let mut tls = connect_mitm_tls(h2_port, vec![b"http/1.1".to_vec()]).await;
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
        tls.write_all(
            format!("GET /multi/1 HTTP/1.1\r\nHost: 127.0.0.1:{h2_port}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp).await;
        assert!(String::from_utf8_lossy(&resp).contains("ok:/multi/1"));
    }

    // --- TEST 4: Replay explicit `h2c` prior-knowledge + Raw HTTP/2 Frame Research Mode (duplicate `:path`!) ---
    let h2c_out = send_raw_request(
        Arc::clone(&store),
        events.clone(),
        ReplayRequestParams {
            project_id: pid.clone(),
            target_host: "127.0.0.1".into(),
            target_port: h2c_port,
            use_tls: false,
            raw_request: b"GET /prior-knowledge HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
            parent_exchange_id: None,
            run_passive: false,
            connect_ip: None,
            sni_override: None,
            protocol: ProtocolOverride::H2c,
            raw_h2_headers: None,
            session_id: None,
            protected_fields: Vec::new(),
        },
    )
    .await;
    assert_eq!(h2c_out.exchange.status_code, Some(200), "err={}", h2c_out.error_text);
    assert_eq!(h2c_out.exchange.http_version, "HTTP/2");
    assert!(String::from_utf8_lossy(&h2c_out.raw_response).contains("h2c_ok:/prior-knowledge"));

    // Raw HTTP/2 frame research mode sending deliberate duplicate `:path` pseudoheader (NO hidden normalization!)
    let dup_pseudo_out = send_raw_request(
        Arc::clone(&store),
        events.clone(),
        ReplayRequestParams {
            project_id: pid.clone(),
            target_host: "127.0.0.1".into(),
            target_port: h2c_port,
            use_tls: false,
            raw_request: Vec::new(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
            parent_exchange_id: None,
            run_passive: false,
            connect_ip: None,
            sni_override: None,
            protocol: ProtocolOverride::H2c,
            raw_h2_headers: Some(vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "http".into()),
                (":authority".into(), "127.0.0.1".into()),
                (":path".into(), "/first".into()),
                (":path".into(), "/duplicate".into()),
            ]),
            session_id: None,
            protected_fields: Vec::new(),
        },
    )
    .await;
    assert_eq!(dup_pseudo_out.exchange.attempt_state, "failed");
    assert!(
        dup_pseudo_out.exchange.failure_stage == "h2_reset"
            || dup_pseudo_out.exchange.failure_stage == "h2_goaway",
        "expected H2 protocol rejection on duplicate :path, got stage={} transforms={:?}",
        dup_pseudo_out.exchange.failure_stage,
        dup_pseudo_out.exchange.transforms
    );
    assert!(dup_pseudo_out
        .exchange
        .transforms
        .contains(&"h2.raw_frame_research_mode".to_string()));

    // --- TEST 5: Live HTTP/1.1 SSE Streaming reaching client & UI BEFORE upstream EOF ---
    {
        let mut ev_rx = events.subscribe();
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(
            format!(
                "GET http://127.0.0.1:{sse_port}/events HTTP/1.1\r\nHost: 127.0.0.1:{sse_port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();

        let mut received = Vec::new();
        let mut buf = [0u8; 1024];
        // Read until `sse-first` arrives while server is STILL BLOCKED on `sse_gate`!
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while !String::from_utf8_lossy(&received).contains("data: sse-first") {
            let n = tokio::time::timeout_at(deadline, s.read(&mut buf))
                .await
                .expect("SSE event 1 must reach client BEFORE upstream EOF!")
                .unwrap();
            assert!(n > 0);
            received.extend_from_slice(&buf[..n]);
        }
        // Release server to send event 2 & close
        sse_gate.notify_one();
        let _ = s.read_to_end(&mut received).await;
        let full = String::from_utf8_lossy(&received);
        assert!(full.contains("data: sse-first") && full.contains("data: sse-second"), "full={full}");

        let mut saw_sse_event = false;
        while let Ok(ev) = ev_rx.try_recv() {
            if let NodeEvent::StreamChunk { chunk_preview, .. } = ev {
                if chunk_preview.contains("sse-first") {
                    saw_sse_event = true;
                }
            }
        }
        assert!(saw_sse_event, "expected live StreamChunk event for SSE before EOF");
    }

    h2_srv.abort();
    h1_srv.abort();
    h2c_srv.abort();
    sse_srv.abort();
    proxy.shutdown();
}

#[tokio::test]
async fn par08_sessions_expired_cookie_csrf_oauth_single_flight_isolation_and_post_macro() {
    use spidertron_core::sessions::{
        AuthHeaderSpec, CookieJar, EnvVar, EnvironmentProfile, ExtractorSource, MacroStep,
        SessionProfile, SessionRule, SessionWorkspace, TokenExtractor, TokenInjection,
        ValidityCheck, SECRET_REDACTED,
    };
    use spidertron_proxy::{load_session_workspace, save_session_workspace_raw};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let csrf_seq = Arc::new(AtomicUsize::new(0));
    let oauth_refresh_hits = Arc::new(AtomicUsize::new(0));
    let post_effect_hits = Arc::new(AtomicUsize::new(0));
    let active_csrf = Arc::new(std::sync::Mutex::new(String::new()));

    let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_port = app_listener.local_addr().unwrap().port();
    let csrf_seq_c = Arc::clone(&csrf_seq);
    let oauth_hits_c = Arc::clone(&oauth_refresh_hits);
    let post_hits_c = Arc::clone(&post_effect_hits);
    let active_csrf_c = Arc::clone(&active_csrf);

    let app_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = app_listener.accept().await {
            let csrf_seq_s = Arc::clone(&csrf_seq_c);
            let oauth_hits_s = Arc::clone(&oauth_hits_c);
            let post_hits_s = Arc::clone(&post_hits_c);
            let active_csrf_s = Arc::clone(&active_csrf_c);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let get_hdr = |name: &str| -> String {
                    req.lines()
                        .skip(1)
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case(name) {
                                Some(v.trim().to_string())
                            } else {
                                None
                            }
                        })
                        .unwrap_or_default()
                };
                let cookie_hdr = get_hdr("cookie");
                let auth_hdr = get_hdr("authorization");
                let csrf_hdr = get_hdr("x-csrf-token");

                let (status, extra_hdrs, body) = match path {
                    "/login" => (
                        "200 OK",
                        "Set-Cookie: sid=alice-fresh-session; Path=/; HttpOnly\r\n",
                        "{\"logged_in\":true}".to_string(),
                    ),
                    "/login-fail" => (
                        "403 Forbidden",
                        "",
                        "{\"error\":\"invalid credentials\"}".to_string(),
                    ),
                    "/csrf" => {
                        let next = csrf_seq_s.fetch_add(1, Ordering::SeqCst) + 1;
                        let tok = format!("csrf-rot-{next}");
                        *active_csrf_s.lock().unwrap() = tok.clone();
                        (
                            "200 OK",
                            "Content-Type: application/json\r\n",
                            format!("{{\"csrf\":\"{tok}\"}}"),
                        )
                    }
                    "/action" => {
                        if !cookie_hdr.contains("sid=alice-fresh-session") {
                            ("401 Unauthorized", "", "session expired".to_string())
                        } else {
                            let expected = active_csrf_s.lock().unwrap().clone();
                            if csrf_hdr != expected || expected.is_empty() {
                                ("403 Forbidden", "", format!("bad csrf got={csrf_hdr} want={expected}"))
                            } else {
                                ("200 OK", "", "action_committed=yes".to_string())
                            }
                        }
                    }
                    "/verify-effect" => {
                        post_hits_s.fetch_add(1, Ordering::SeqCst);
                        (
                            "200 OK",
                            "Content-Type: application/json\r\n",
                            "{\"effect\":\"confirmed\"}".to_string(),
                        )
                    }
                    "/oauth/token" => {
                        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                        oauth_hits_s.fetch_add(1, Ordering::SeqCst);
                        (
                            "200 OK",
                            "Content-Type: application/json\r\n",
                            "{\"access_token\":\"fresh-oauth-bearer-999\"}".to_string(),
                        )
                    }
                    "/oauth/protected" => {
                        if auth_hdr == "Bearer fresh-oauth-bearer-999" {
                            ("200 OK", "", "oauth_ok".to_string())
                        } else {
                            ("401 Unauthorized", "", "token expired".to_string())
                        }
                    }
                    "/whoami" => ("200 OK", "", format!("cookie={cookie_hdr}")),
                    _ => ("404 Not Found", "", "missing".to_string()),
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\n{extra_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let store: Arc<dyn ProjectStore> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let proj = store.create_project("par08-proj", "", "test").unwrap();
    let pid = proj.id.clone();
    let (events, _) = broadcast::channel::<NodeEvent>(256);

    // Build workspace with:
    // - `alice`: stale cookie + rotating CSRF pre-macro + 401 login recovery + post-effect macro
    // - `bob`: isolated distinct cookie jar (never shares with alice!)
    // - `oauth-user`: expired bearer token + secret refresh_token + single-flight OAuth refresh macro
    // - `broken-auth`: 401 with failing recovery macro -> must stop with visible `session_recovery` reason
    let mut alice_jar = CookieJar::default();
    alice_jar.set_cookie("sid", "stale-expired-0", "127.0.0.1");
    let mut bob_jar = CookieJar::default();
    bob_jar.set_cookie("sid", "bob-isolated-777", "127.0.0.1");
    let mut broken_jar = CookieJar::default();
    broken_jar.set_cookie("sid", "broken-stale", "127.0.0.1");

    let workspace = SessionWorkspace {
        environments: vec![EnvironmentProfile {
            id: "env-prod".into(),
            name: "Local Test Env".into(),
            enabled: true,
            priority: 10,
            vars: vec![EnvVar {
                key: "oauth_refresh_secret".into(),
                value: "SUPER-SECRET-REFRESH-TOKEN-DO-NOT-LOG".into(),
                is_secret: true,
            }],
        }],
        sessions: vec![
            SessionProfile {
                id: "alice".into(),
                name: "Alice".into(),
                description: "Expired cookie + rotating CSRF + post effect".into(),
                enabled: true,
                cookie_jar: alice_jar,
                vars: Vec::new(),
                auth_headers: Vec::new(),
            },
            SessionProfile {
                id: "bob".into(),
                name: "Bob".into(),
                description: "Isolated parallel identity".into(),
                enabled: true,
                cookie_jar: bob_jar,
                vars: Vec::new(),
                auth_headers: Vec::new(),
            },
            SessionProfile {
                id: "oauth-user".into(),
                name: "OAuth User".into(),
                description: "OAuth bearer refresh".into(),
                enabled: true,
                cookie_jar: CookieJar::default(),
                vars: vec![EnvVar {
                    key: "access_token".into(),
                    value: "expired-jwt-token".into(),
                    is_secret: true,
                }],
                auth_headers: vec![AuthHeaderSpec {
                    name: "Authorization".into(),
                    value_template: "Bearer {{access_token}}".into(),
                    is_secret: true,
                }],
            },
            SessionProfile {
                id: "broken-auth".into(),
                name: "Broken Auth".into(),
                description: "Failing recovery".into(),
                enabled: true,
                cookie_jar: broken_jar,
                vars: Vec::new(),
                auth_headers: Vec::new(),
            },
        ],
        rules: vec![
            SessionRule {
                id: "rule-alice".into(),
                name: "Alice CSRF + Cookie Recovery + Post Effect".into(),
                enabled: true,
                priority: 10,
                session_id: "alice".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: Some("/action".into()),
                use_cookie_jar: true,
                inject_auth_headers: true,
                pre_macro: vec![MacroStep {
                    name: "fetch-csrf".into(),
                    target_host: "127.0.0.1".into(),
                    target_port: app_port,
                    use_tls: false,
                    raw_request_template: format!(
                        "GET /csrf HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"
                    ),
                    use_cookie_jar: true,
                    extractors: vec![TokenExtractor {
                        var_name: "csrf_token".into(),
                        source: ExtractorSource::ResponseJsonField {
                            path: "csrf".into(),
                        },
                        is_secret: true,
                    }],
                    expected_status_codes: vec![200],
                }],
                inject_targets: vec![TokenInjection::Header {
                    name: "X-CSRF-Token".into(),
                    var_name: "csrf_token".into(),
                    prefix: String::new(),
                }],
                validity_check: Some(ValidityCheck {
                    invalid_status_codes: vec![401],
                    invalid_body_regex: Some("session expired".into()),
                    invalid_location_regex: None,
                }),
                recovery_macro: vec![MacroStep {
                    name: "relogin".into(),
                    target_host: "127.0.0.1".into(),
                    target_port: app_port,
                    use_tls: false,
                    raw_request_template: format!(
                        "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                    use_cookie_jar: true,
                    extractors: Vec::new(),
                    expected_status_codes: vec![200],
                }],
                post_macro: vec![MacroStep {
                    name: "verify-effect".into(),
                    target_host: "127.0.0.1".into(),
                    target_port: app_port,
                    use_tls: false,
                    raw_request_template: format!(
                        "GET /verify-effect HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"
                    ),
                    use_cookie_jar: true,
                    extractors: vec![TokenExtractor {
                        var_name: "effect_status".into(),
                        source: ExtractorSource::ResponseJsonField {
                            path: "effect".into(),
                        },
                        is_secret: false,
                    }],
                    expected_status_codes: vec![200],
                }],
                max_recovery_retries: 2,
            },
            SessionRule {
                id: "rule-oauth".into(),
                name: "OAuth Single-Flight Refresh".into(),
                enabled: true,
                priority: 10,
                session_id: "oauth-user".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: Some("/oauth/".into()),
                use_cookie_jar: false,
                inject_auth_headers: true,
                pre_macro: Vec::new(),
                inject_targets: Vec::new(),
                validity_check: Some(ValidityCheck {
                    invalid_status_codes: vec![401],
                    invalid_body_regex: None,
                    invalid_location_regex: None,
                }),
                recovery_macro: vec![MacroStep {
                    name: "oauth-refresh".into(),
                    target_host: "127.0.0.1".into(),
                    target_port: app_port,
                    use_tls: false,
                    raw_request_template: format!(
                        "POST /oauth/token HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nContent-Type: application/x-www-form-urlencoded\r\nConnection: close\r\n\r\ngrant_type=refresh_token&refresh_token={{{{oauth_refresh_secret}}}}"
                    ),
                    use_cookie_jar: false,
                    extractors: vec![TokenExtractor {
                        var_name: "access_token".into(),
                        source: ExtractorSource::ResponseJsonField {
                            path: "access_token".into(),
                        },
                        is_secret: true,
                    }],
                    expected_status_codes: vec![200],
                }],
                post_macro: Vec::new(),
                max_recovery_retries: 1,
            },
            SessionRule {
                id: "rule-broken".into(),
                name: "Failing Recovery".into(),
                enabled: true,
                priority: 10,
                session_id: "broken-auth".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: None,
                use_cookie_jar: true,
                inject_auth_headers: false,
                pre_macro: Vec::new(),
                inject_targets: Vec::new(),
                validity_check: Some(ValidityCheck {
                    invalid_status_codes: vec![401],
                    invalid_body_regex: None,
                    invalid_location_regex: None,
                }),
                recovery_macro: vec![MacroStep {
                    name: "failing-login".into(),
                    target_host: "127.0.0.1".into(),
                    target_port: app_port,
                    use_tls: false,
                    raw_request_template: format!(
                        "POST /login-fail HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                    use_cookie_jar: true,
                    extractors: Vec::new(),
                    expected_status_codes: vec![200],
                }],
                post_macro: Vec::new(),
                max_recovery_retries: 1,
            },
        ],
    };
    save_session_workspace_raw(store.as_ref(), &pid, &workspace).unwrap();

    // --- 1. Alice: Expired cookie -> auto relogin + rotating CSRF pre-macro + post-effect macro! ---
    let alice_out = send_raw_request(
        Arc::clone(&store),
        events.clone(),
        ReplayRequestParams {
            project_id: pid.clone(),
            target_host: "127.0.0.1".into(),
            target_port: app_port,
            use_tls: false,
            raw_request: format!(
                "POST /action HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
            parent_exchange_id: None,
            run_passive: false,
            connect_ip: None,
            sni_override: None,
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id: Some("alice".into()),
            protected_fields: Vec::new(),
        },
    )
    .await;
    assert_eq!(alice_out.exchange.status_code, Some(200), "err={}", alice_out.error_text);
    assert!(String::from_utf8_lossy(&alice_out.raw_response).contains("action_committed=yes"));
    assert_eq!(post_effect_hits.load(Ordering::SeqCst), 1, "post-request-effect macro must run");
    assert!(alice_out
        .exchange
        .transforms
        .iter()
        .any(|t| t == "session.single_flight_refresh"));

    // --- 2. Concurrent OAuth expiry across 6 parallel workers triggers EXACTLY ONE refresh! ---
    let mut futs = Vec::new();
    for _ in 0..6 {
        let store_c = Arc::clone(&store);
        let ev_c = events.clone();
        let pid_c = pid.clone();
        futs.push(tokio::spawn(async move {
            send_raw_request(
                store_c,
                ev_c,
                ReplayRequestParams {
                    project_id: pid_c,
                    target_host: "127.0.0.1".into(),
                    target_port: app_port,
                    use_tls: false,
                    raw_request: format!(
                        "GET /oauth/protected HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"
                    )
                    .into_bytes(),
                    auto_content_length: false,
                    source: TrafficSource::Automate,
                    attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
                    parent_exchange_id: None,
                    run_passive: false,
                    connect_ip: None,
                    sni_override: None,
                    protocol: Default::default(),
                    raw_h2_headers: None,
                    session_id: Some("oauth-user".into()),
                    protected_fields: Vec::new(),
                },
            )
            .await
        }));
    }
    for f in futs {
        let out = f.await.unwrap();
        assert_eq!(out.exchange.status_code, Some(200), "err={}", out.error_text);
        assert!(String::from_utf8_lossy(&out.raw_response).contains("oauth_ok"));
        // Secret refresh token and secret bearer token must NEVER appear in mutation traces!
        let trace_blob = out.exchange.transforms.join(" ");
        assert!(!trace_blob.contains("SUPER-SECRET-REFRESH-TOKEN-DO-NOT-LOG"));
        assert!(!trace_blob.contains("fresh-oauth-bearer-999"));
    }
    assert_eq!(
        oauth_refresh_hits.load(Ordering::SeqCst),
        1,
        "concurrent expiry across 6 parallel requests must trigger exactly ONE single-flight OAuth refresh!"
    );

    // --- 3. Parallel requests with two distinct identities (`alice` vs `bob`) have ZERO cookie contamination! ---
    let mut iso_futs = Vec::new();
    for i in 0..8 {
        let is_alice = i % 2 == 0;
        let sid = if is_alice { "alice" } else { "bob" };
        let expected = if is_alice {
            "sid=alice-fresh-session"
        } else {
            "sid=bob-isolated-777"
        };
        let store_c = Arc::clone(&store);
        let ev_c = events.clone();
        let pid_c = pid.clone();
        iso_futs.push(tokio::spawn(async move {
            let out = send_raw_request(
                store_c,
                ev_c,
                ReplayRequestParams {
                    project_id: pid_c,
                    target_host: "127.0.0.1".into(),
                    target_port: app_port,
                    use_tls: false,
                    raw_request: format!(
                        "GET /whoami HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"
                    )
                    .into_bytes(),
                    auto_content_length: false,
                    source: TrafficSource::Replay,
                    attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
                    parent_exchange_id: None,
                    run_passive: false,
                    connect_ip: None,
                    sni_override: None,
                    protocol: Default::default(),
                    raw_h2_headers: None,
                    session_id: Some(sid.into()),
                    protected_fields: Vec::new(),
                },
            )
            .await;
            (sid, expected, String::from_utf8_lossy(&out.raw_response).to_string())
        }));
    }
    for f in iso_futs {
        let (sid, expected, resp) = f.await.unwrap();
        assert!(resp.contains(expected), "identity {sid} contaminated: {resp}");
    }

    // --- 4. Failed recovery stops cleanly with visible `session_recovery` failure reason! ---
    let broken_out = send_raw_request(
        Arc::clone(&store),
        events.clone(),
        ReplayRequestParams {
            project_id: pid.clone(),
            target_host: "127.0.0.1".into(),
            target_port: app_port,
            use_tls: false,
            raw_request: format!(
                "POST /action HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
            parent_exchange_id: None,
            run_passive: false,
            connect_ip: None,
            sni_override: None,
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id: Some("broken-auth".into()),
            protected_fields: Vec::new(),
        },
    )
    .await;
    assert_eq!(broken_out.exchange.attempt_state, "failed");
    assert_eq!(broken_out.exchange.failure_stage, "session_recovery");
    assert!(broken_out.error_text.contains("session recovery failed"));

    // --- 5. Redacted workspace view never exposes secret values ---
    let redacted_ws = load_session_workspace(store.as_ref(), &pid).redacted();
    let ws_json = serde_json::to_string(&redacted_ws).unwrap();
    assert!(ws_json.contains(SECRET_REDACTED));
    assert!(!ws_json.contains("SUPER-SECRET-REFRESH-TOKEN-DO-NOT-LOG"));
    assert!(!ws_json.contains("fresh-oauth-bearer-999"));
    assert!(!ws_json.contains("alice-fresh-session"));

    app_srv.abort();
}

#[tokio::test]
async fn par10_lazy_jobs_shared_pools_live_scope_revocation_cancellation_and_restart_recovery() {
    use spidertron_core::attribution::{new_id, now_ms};
    use spidertron_core::scope::{ScopeRule, ScopeRuleType};
    use spidertron_proxy::automate::{load_fuzz_checkpoint, save_fuzz_checkpoint};
    use spidertron_proxy::{
        global_pool_manager, save_project_pools, DelayStrategy, FuzzCheckpoint, QuickScanJobRecord,
        QuickScanRunner, ResourcePoolConfig, StartQuickScanRequest,
    };
    use spidertron_store::{FuzzJobRecord, FuzzResultRecord};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. Target server tracking peak concurrency, all seen paths, and optional 429 on /rl?i=2
    let current_in_flight = Arc::new(AtomicUsize::new(0));
    let peak_in_flight = Arc::new(AtomicUsize::new(0));
    let total_hits = Arc::new(AtomicUsize::new(0));
    let seen_paths: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
    let scope_revocation_hold = Arc::new(AtomicBool::new(false));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_port = listener.local_addr().unwrap().port();
    {
        let cur = Arc::clone(&current_in_flight);
        let peak = Arc::clone(&peak_in_flight);
        let hits = Arc::clone(&total_hits);
        let paths = Arc::clone(&seen_paths);
        let hold = Arc::clone(&scope_revocation_hold);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let cur = Arc::clone(&cur);
                let peak = Arc::clone(&peak);
                let hits = Arc::clone(&hits);
                let paths = Arc::clone(&paths);
                let hold = Arc::clone(&hold);
                tokio::spawn(async move {
                    let now_in = cur.fetch_add(1, Ordering::SeqCst) + 1;
                    let mut p = peak.load(Ordering::SeqCst);
                    while now_in > p {
                        match peak.compare_exchange_weak(p, now_in, Ordering::SeqCst, Ordering::Relaxed) {
                            Ok(_) => break,
                            Err(actual) => p = actual,
                        }
                    }
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first_line = req_str.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/").to_string();
                    hits.fetch_add(1, Ordering::SeqCst);
                    paths.lock().unwrap().push(path.clone());

                    // Hold the first discovery request and one Automate
                    // response while later sitemap requests remain queued.
                    if hold.load(Ordering::SeqCst)
                        && (path == "/robots.txt"
                            || path.starts_with("/rev?i=")) {
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(30), async {
                            while hold.load(Ordering::SeqCst) {
                                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                            }
                        }).await;
                    }

                    // Small delay so concurrent tools overlap visibly
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;

                    let (status, body) = if path == "/rl?i=2" {
                        ("429 Too Many Requests", "rate limited".to_string())
                    } else if path == "/crawl-root" {
                        (
                            "200 OK",
                            "<html><body>\
                             <a href=\"/p1\">1</a><a href=\"/p2\">2</a><a href=\"/p3\">3</a>\
                             <a href=\"/p4\">4</a><a href=\"/p5\">5</a><a href=\"/p6\">6</a>\
                             </body></html>"
                                .to_string(),
                        )
                    } else {
                        ("200 OK", format!("ok:{path}"))
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                    cur.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
    }

    // Stalling server for immediate in-flight cancellation verification
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_port = stall_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = stall_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _hold_open = s;
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            });
        }
    });

    let store: Arc<dyn ProjectStore> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let proj = store.create_project("par10-test", "PAR-10", "fabian").unwrap();
    let pid = proj.id.clone();
    let (events, _) = broadcast::channel::<NodeEvent>(512);
    let runner = Arc::new(AutomateRunner::new());
    let qs = Arc::new(QuickScanRunner::new());

    // Ensure explicit include scope for 127.0.0.1
    store
        .upsert_scope_rule(
            &ScopeRule {
                id: new_id(),
                project_id: pid.clone(),
                rule_type: ScopeRuleType::Include,
                scheme: None,
                host_pattern: "127.0.0.1".into(),
                port: None,
                path_pattern: None,
                is_regex: false,
                enabled: true,
                priority: 0,
            },
            "fabian",
        )
        .unwrap();

    // --- 1. Shared resource pool across Automate + Quickscan (max_concurrency=2, budget=7) ---
    save_project_pools(
        store.as_ref(),
        &pid,
        &[ResourcePoolConfig {
            id: "shared-local".into(),
            name: "Shared Local Pool".into(),
            enabled: true,
            host_pattern: "127.0.0.1".into(),
            max_concurrency: 2,
            max_requests_per_second: None,
            max_total_requests: Some(7),
            delay_strategy: DelayStrategy::Fixed { ms: 0 },
            pause_on_status_codes: Vec::new(),
            enforce_live_scope: true,
        }],
    )
    .unwrap();

    let fuzz_shared = runner
        .start_job(
            Arc::clone(&store),
            events.clone(),
            StartFuzzRequest {
                project_id: pid.clone(),
                name: "shared-pool-fuzz".into(),
                target_host: "127.0.0.1".into(),
                target_port: app_port,
                use_tls: false,
                attack_mode: AttackMode::Sniper,
                template_raw: format!(
                    "GET /shared?i=§0§ HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"
                )
                .into_bytes(),
                payload_sets: vec![(0..6).map(|i| i.to_string()).collect()],
                grep_pattern: String::new(),
                concurrency: 6,
                delay_ms: 0,
                auto_content_length: false,
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
                session_id: None,
                pool_id: Some("shared-local".into()),
                require_in_scope: true,
            },
        )
        .unwrap();

    let qs_shared = qs
        .start_job(
            Arc::clone(&store),
            events.clone(),
            StartQuickScanRequest {
                project_id: pid.clone(),
                target: format!("http://127.0.0.1:{app_port}/crawl-root"),
                branch_path_prefix: None,
                additional_seed_urls: Vec::new(),
                include_subdomains: false,
                max_pages: 6,
                max_audit_requests: 3250,
                max_depth: 2,
                concurrency: 4,
                delay_ms: 0,
                mode: Default::default(),
                engine: Default::default(),
                allow_state_changing: false,
                audit_level: Default::default(),
                requests_per_second: None,
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
                session_id: None,
                pool_id: Some("shared-local".into()),
            },
        )
        .unwrap();

    for _ in 0..120 {
        let fj = store.get_fuzz_job(&pid, &fuzz_shared.id).unwrap().unwrap();
        let qj = qs.get_job(&pid, &qs_shared.id).unwrap();
        if fj.status != "running" && qj.status != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let fj_end = store.get_fuzz_job(&pid, &fuzz_shared.id).unwrap().unwrap();
    let qj_end = qs.get_job(&pid, &qs_shared.id).unwrap();
    assert_ne!(fj_end.status, "running");
    assert_ne!(qj_end.status, "running");
    assert!(
        peak_in_flight.load(Ordering::SeqCst) <= 2,
        "shared pool max_concurrency=2 was exceeded: peak={}",
        peak_in_flight.load(Ordering::SeqCst)
    );
    assert!(
        total_hits.load(Ordering::SeqCst) <= 7,
        "shared pool max_total_requests=7 was exceeded: hits={}",
        total_hits.load(Ordering::SeqCst)
    );
    assert!(
        fj_end.status == "paused" || qj_end.status == "paused",
        "budget exhaustion must pause at least one job cleanly (fuzz={}, qs={})",
        fj_end.status,
        qj_end.status
    );
    let pool_stats = global_pool_manager().stats_for_project(store.as_ref(), &pid);
    assert_eq!(pool_stats.len(), 1);
    assert!(pool_stats[0].peak_in_flight <= 2);
    assert_eq!(pool_stats[0].requests_dispatched, 7);

    // --- 2. 429 adaptive backoff + pause trigger + live pool reassignment + resume ---
    save_project_pools(
        store.as_ref(),
        &pid,
        &[
            ResourcePoolConfig {
                id: "throttle-pool".into(),
                name: "Adaptive Throttle".into(),
                enabled: true,
                host_pattern: "127.0.0.1".into(),
                max_concurrency: 1,
                max_requests_per_second: None,
                max_total_requests: None,
                delay_strategy: DelayStrategy::Adaptive {
                    base_ms: 5,
                    backoff_multiplier: 3.0,
                    max_ms: 500,
                },
                pause_on_status_codes: vec![429],
                enforce_live_scope: true,
            },
            ResourcePoolConfig {
                id: "fast-pool".into(),
                name: "Fast Unlimited".into(),
                enabled: true,
                host_pattern: "127.0.0.1".into(),
                max_concurrency: 2,
                max_requests_per_second: None,
                max_total_requests: None,
                delay_strategy: DelayStrategy::Fixed { ms: 0 },
                pause_on_status_codes: Vec::new(),
                enforce_live_scope: true,
            },
        ],
    )
    .unwrap();

    seen_paths.lock().unwrap().clear();
    let rl_job = runner
        .start_job(
            Arc::clone(&store),
            events.clone(),
            StartFuzzRequest {
                project_id: pid.clone(),
                name: "rl-adaptive".into(),
                target_host: "127.0.0.1".into(),
                target_port: app_port,
                use_tls: false,
                attack_mode: AttackMode::Sniper,
                template_raw: format!(
                    "GET /rl?i=§0§ HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"
                )
                .into_bytes(),
                payload_sets: vec![(0..5).map(|i| i.to_string()).collect()],
                grep_pattern: String::new(),
                concurrency: 1,
                delay_ms: 0,
                auto_content_length: false,
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
                session_id: None,
                pool_id: Some("throttle-pool".into()),
                require_in_scope: true,
            },
        )
        .unwrap();

    for _ in 0..100 {
        let j = store.get_fuzz_job(&pid, &rl_job.id).unwrap().unwrap();
        if j.status != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let rl_paused = store.get_fuzz_job(&pid, &rl_job.id).unwrap().unwrap();
    assert_eq!(rl_paused.status, "paused", "429 trigger must pause job");
    let cp = load_fuzz_checkpoint(store.as_ref(), &rl_job.id).unwrap();
    assert!(
        cp.pause_reason.as_deref().unwrap_or("").contains("HTTP 429"),
        "checkpoint must record HTTP 429 pause trigger: {:?}",
        cp.pause_reason
    );
    let st_after_429 = global_pool_manager().stats_for_project(store.as_ref(), &pid);
    let throttle_st = st_after_429.iter().find(|s| s.pool_id == "throttle-pool").unwrap();
    assert!(
        throttle_st.adaptive_delay_ms >= 15,
        "adaptive backoff must increase delay after 429, got {}",
        throttle_st.adaptive_delay_ms
    );

    // Reassign job to `fast-pool` and resume from checkpoint without re-sending iterations 0..=2
    let reassigned = runner
        .reassign_pool(store.as_ref(), &pid, &rl_job.id, Some("fast-pool".into()))
        .unwrap();
    assert_eq!(reassigned.pool_id.as_deref(), Some("fast-pool"));
    runner
        .resume_interrupted_job(Arc::clone(&store), events.clone(), &pid, &rl_job.id, false)
        .unwrap();
    for _ in 0..100 {
        let j = store.get_fuzz_job(&pid, &rl_job.id).unwrap().unwrap();
        if j.status == "completed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let rl_done = store.get_fuzz_job(&pid, &rl_job.id).unwrap().unwrap();
    assert_eq!(rl_done.status, "completed");
    let rl_results = store.list_fuzz_results(&pid, &rl_job.id).unwrap();
    assert_eq!(rl_results.len(), 5, "all 5 iterations completed with zero duplicates");
    let hit_rl2 = seen_paths
        .lock()
        .unwrap()
        .iter()
        .filter(|p| *p == "/rl?i=2")
        .count();
    assert_eq!(hit_rl2, 1, "already-completed 429 iteration must not be duplicated on resume");

    // --- 3. Live scope revocation mid-job stops Automate AND Quickscan immediately ---
    seen_paths.lock().unwrap().clear();
    scope_revocation_hold.store(true, Ordering::SeqCst);
    let scope_fuzz = runner
        .start_job(
            Arc::clone(&store),
            events.clone(),
            StartFuzzRequest {
                project_id: pid.clone(),
                name: "scope-revoke-fuzz".into(),
                target_host: "127.0.0.1".into(),
                target_port: app_port,
                use_tls: false,
                attack_mode: AttackMode::Sniper,
                template_raw: format!(
                    "GET /rev?i=§0§ HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"
                )
                .into_bytes(),
                payload_sets: vec![(0..10).map(|i| i.to_string()).collect()],
                grep_pattern: String::new(),
                concurrency: 1,
                delay_ms: 20,
                auto_content_length: false,
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
                session_id: None,
                pool_id: Some("fast-pool".into()),
                require_in_scope: true,
            },
        )
        .unwrap();

    let scope_qs = qs
        .start_job(
            Arc::clone(&store),
            events.clone(),
            StartQuickScanRequest {
                project_id: pid.clone(),
                target: format!("http://127.0.0.1:{app_port}/crawl-root"),
                branch_path_prefix: None,
                additional_seed_urls: Vec::new(),
                include_subdomains: false,
                max_pages: 10,
                max_audit_requests: 3250,
                max_depth: 2,
                concurrency: 1,
                delay_ms: 20,
                mode: Default::default(),
                engine: Default::default(),
                allow_state_changing: false,
                audit_level: Default::default(),
                requests_per_second: None,
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
                session_id: None,
                pool_id: Some("fast-pool".into()),
            },
        )
        .unwrap();

    // Observe the first discovery request and a fuzz request in flight before
    // revocation, independent of CI scheduling latency.
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        loop {
            let (fuzz_seen, crawl_seen) = {
                let paths = seen_paths.lock().unwrap();
                (paths.iter().any(|path| path.starts_with("/rev?i=")),
                    paths.iter().any(|path| path == "/robots.txt"))
            };
            if fuzz_seen && crawl_seen { break; }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }).await.unwrap_or_else(|_| panic!("both jobs must send before scope revocation: paths={:?}, fuzz={:?}, quickscan={:?}",
        seen_paths.lock().unwrap().clone(),
        store.get_fuzz_job(&pid, &scope_fuzz.id).unwrap().unwrap().status,
        qs.get_job(&pid, &scope_qs.id).unwrap().status));
    assert_eq!(store.get_fuzz_job(&pid, &scope_fuzz.id).unwrap().unwrap().status, "running");
    assert_eq!(qs.get_job(&pid, &scope_qs.id).unwrap().status, "running");
    let excl_rule = store
        .upsert_scope_rule(
            &ScopeRule {
                id: new_id(),
                project_id: pid.clone(),
                rule_type: ScopeRuleType::Exclude,
                scheme: None,
                host_pattern: "127.0.0.1".into(),
                port: None,
                path_pattern: None,
                is_regex: false,
                enabled: true,
                priority: 100,
            },
            "fabian",
        )
        .unwrap();
    scope_revocation_hold.store(false, Ordering::SeqCst);

    for _ in 0..100 {
        let fj = store.get_fuzz_job(&pid, &scope_fuzz.id).unwrap().unwrap();
        let qj = qs.get_job(&pid, &scope_qs.id).unwrap();
        if fj.status != "running" && qj.status != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let sf_end = store.get_fuzz_job(&pid, &scope_fuzz.id).unwrap().unwrap();
    let sq_end = qs.get_job(&pid, &scope_qs.id).unwrap();
    assert_eq!(sf_end.status, "paused", "live scope revocation must pause Automate");
    assert!(sf_end.completed_requests < 10);
    assert_eq!(sq_end.status, "paused", "live scope revocation must pause Quickscan");
    assert!(sq_end.error_text.contains("live scope revoked"));

    // Clean up exclude rule for subsequent tests
    store.delete_scope_rule(&pid, &excl_rule.id).unwrap();

    // --- 4. Immediate in-flight cancellation on stalling target ---
    let cancel_t0 = std::time::Instant::now();
    let stall_job = runner
        .start_job(
            Arc::clone(&store),
            events.clone(),
            StartFuzzRequest {
                project_id: pid.clone(),
                name: "stall-cancel".into(),
                target_host: "127.0.0.1".into(),
                target_port: stall_port,
                use_tls: false,
                attack_mode: AttackMode::Sniper,
                template_raw: format!(
                    "GET /stall?i=§0§ HTTP/1.1\r\nHost: 127.0.0.1:{stall_port}\r\nConnection: close\r\n\r\n"
                )
                .into_bytes(),
                payload_sets: vec![vec!["a".into(), "b".into(), "c".into()]],
                grep_pattern: String::new(),
                concurrency: 2,
                delay_ms: 0,
                auto_content_length: false,
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
                session_id: None,
                pool_id: Some("fast-pool".into()),
                require_in_scope: false,
            },
        )
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    runner.cancel(&stall_job.id).unwrap();
    for _ in 0..40 {
        let j = store.get_fuzz_job(&pid, &stall_job.id).unwrap().unwrap();
        if j.status == "cancelled" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    let stall_end = store.get_fuzz_job(&pid, &stall_job.id).unwrap().unwrap();
    assert_eq!(stall_end.status, "cancelled");
    assert!(
        cancel_t0.elapsed() < std::time::Duration::from_millis(1200),
        "in-flight cancellation must abort stalling requests immediately (elapsed {:?})",
        cancel_t0.elapsed()
    );

    // --- 5. Simulated daemon restart recovery & idempotent vs non-idempotent resume policy ---
    let get_job_id = new_id();
    let get_tpl = format!(
        "GET /recover?i=§0§ HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    store
        .insert_fuzz_job(&FuzzJobRecord {
            id: get_job_id.clone(),
            project_id: pid.clone(),
            name: "crashed-get".into(),
            target_host: "127.0.0.1".into(),
            target_port: app_port,
            use_tls: false,
            attack_mode: AttackMode::Sniper,
            template_raw: get_tpl.clone(),
            template_text: String::from_utf8_lossy(&get_tpl).to_string(),
            payload_sets: vec![(0..5).map(|i| i.to_string()).collect()],
            grep_pattern: String::new(),
            concurrency: 1,
            delay_ms: 0,
            auto_content_length: false,
            status: "running".into(),
            total_requests: 5,
            completed_requests: 2,
            actor_name: "fabian".into(),
            actor_kind: ActorKind::Agent,
            task_id: None,
            created_at_ms: now_ms(),
            finished_at_ms: None,
        })
        .unwrap();
    for i in 0..2 {
        store
            .insert_fuzz_result(&FuzzResultRecord {
                id: new_id(),
                project_id: pid.clone(),
                job_id: get_job_id.clone(),
                exchange_id: None,
                iteration: i,
                payloads: vec![i.to_string()],
                status_code: Some(200),
                resp_len: 10,
                word_count: 1,
                line_count: 1,
                duration_ms: 1,
                grep_matched: false,
                error_text: String::new(),
                created_at_ms: now_ms(),
            })
            .unwrap();
    }
    save_fuzz_checkpoint(
        store.as_ref(),
        &FuzzCheckpoint {
            job_id: get_job_id.clone(),
            project_id: pid.clone(),
            next_iteration: 2,
            completed_requests: 2,
            pool_id: Some("fast-pool".into()),
            session_id: None,
            require_in_scope: true,
            pause_reason: None,
            payload_specs: Vec::new(),
            extract_columns: Vec::new(),
            updated_at_ms: now_ms(),
        },
    );

    let post_job_id = new_id();
    let post_tpl = format!(
        "POST /mutate?i=§0§ HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest"
    )
    .into_bytes();
    store
        .insert_fuzz_job(&FuzzJobRecord {
            id: post_job_id.clone(),
            project_id: pid.clone(),
            name: "crashed-post".into(),
            target_host: "127.0.0.1".into(),
            target_port: app_port,
            use_tls: false,
            attack_mode: AttackMode::Sniper,
            template_raw: post_tpl.clone(),
            template_text: String::from_utf8_lossy(&post_tpl).to_string(),
            payload_sets: vec![vec!["0".into(), "1".into(), "2".into()]],
            grep_pattern: String::new(),
            concurrency: 1,
            delay_ms: 0,
            auto_content_length: true,
            status: "running".into(),
            total_requests: 3,
            completed_requests: 1,
            actor_name: "fabian".into(),
            actor_kind: ActorKind::Agent,
            task_id: None,
            created_at_ms: now_ms(),
            finished_at_ms: None,
        })
        .unwrap();
    save_fuzz_checkpoint(
        store.as_ref(),
        &FuzzCheckpoint {
            job_id: post_job_id.clone(),
            project_id: pid.clone(),
            next_iteration: 1,
            completed_requests: 1,
            pool_id: Some("fast-pool".into()),
            session_id: None,
            require_in_scope: true,
            pause_reason: None,
            payload_specs: Vec::new(),
            extract_columns: Vec::new(),
            updated_at_ms: now_ms(),
        },
    );

    // Seed a crashed "running" Quickscan in node_meta to verify restart recovery
    let crashed_qs = QuickScanJobRecord {
        id: new_id(),
        project_id: pid.clone(),
        target_input: "http://127.0.0.1".into(),
        seed_url: "http://127.0.0.1/".into(),
        branch_path_prefix: None,
        branch_start_url_count: None,
        host: "127.0.0.1".into(),
        scope_rule_ids: Vec::new(),
        scope_added: false,
        status: "running".into(),
        phase: "crawling".into(),
        max_pages: 10,
        max_audit_requests: 3250,
        max_depth: 2,
        engine: Default::default(),
        allow_state_changing: false,
        browser_requests_sent: 0,
        browser_requests_blocked: 0,
        browser_tabs_activated: 0,
        browser_get_forms_submitted: 0,
        browser_forms_attempted: 0,
        browser_coverage: Default::default(),
        operation: Default::default(),
        selected_node_id: None,
        audit_items_total: 0,
        selected_records_without_status: 0,
        selected_records_without_response_bytes: 0,
        max_audit_items: 0,
        audit_items_done: 0,
        audit_items_skipped: 0,
        mode: Default::default(),
        audit_level: Default::default(),
        requests_per_second: None,
        audit_requests_sent: 0,
        audit_checks_skipped: 0,
        audit_check_coverage: Vec::new(),
        audit_skip_reasons: Vec::new(),
        pages_crawled: 3,
        depth_reached: 2,
        pages_by_depth: vec![1, 1, 1],
        page_samples_by_depth: Vec::new(),
        indexed_pages_by_depth: None,
        http_status_counts_by_depth: Vec::new(),
        metadata_responses: Some(Default::default()),
        security_metadata_samples: Some(Vec::new()),
        navigation_responses_missing: Some(0),
        metadata_responses_missing: Some(0),
        urls_discovered: 7,
        findings_count: 1,
        passive_responses_submitted: 0,
        passive_check_coverage: Vec::new(),
        current_url: "http://127.0.0.1/p3".into(),
        error_text: String::new(),
        actor_name: "fabian".into(),
        actor_kind: ActorKind::Agent,
        task_id: None,
        created_at_ms: now_ms(),
        finished_at_ms: None,
    };
    let mut legacy_qs = serde_json::to_value(&crashed_qs).unwrap();
    legacy_qs.as_object_mut().unwrap().remove("max_audit_requests");
    legacy_qs.as_object_mut().unwrap().remove("depth_reached");
    legacy_qs.as_object_mut().unwrap().remove("pages_by_depth");
    legacy_qs.as_object_mut().unwrap().remove("page_samples_by_depth");
    legacy_qs.as_object_mut().unwrap().remove("http_status_counts_by_depth");
    legacy_qs.as_object_mut().unwrap().remove("metadata_responses");
    legacy_qs.as_object_mut().unwrap().remove("security_metadata_samples");
    legacy_qs.as_object_mut().unwrap().remove("navigation_responses_missing");
    legacy_qs.as_object_mut().unwrap().remove("metadata_responses_missing");
    legacy_qs.as_object_mut().unwrap().remove("passive_responses_submitted");
    legacy_qs.as_object_mut().unwrap().remove("passive_check_coverage");
    legacy_qs.as_object_mut().unwrap().remove("selected_records_without_status");
    legacy_qs.as_object_mut().unwrap().remove("selected_records_without_response_bytes");
    let recovered_legacy: QuickScanJobRecord = serde_json::from_value(legacy_qs.clone()).unwrap();
    assert_eq!(recovered_legacy.max_audit_requests, 5000);
    assert_eq!(recovered_legacy.depth_reached, 0);
    assert!(recovered_legacy.pages_by_depth.is_empty());
    assert!(recovered_legacy.page_samples_by_depth.is_empty());
    assert!(recovered_legacy.http_status_counts_by_depth.is_empty());
    assert!(recovered_legacy.metadata_responses.is_none());
    assert!(recovered_legacy.security_metadata_samples.is_none());
    assert!(recovered_legacy.navigation_responses_missing.is_none());
    assert!(recovered_legacy.metadata_responses_missing.is_none());
    assert!(recovered_legacy.branch_start_url_count.is_none());
    assert_eq!(recovered_legacy.passive_responses_submitted, 0);
    assert!(recovered_legacy.passive_check_coverage.is_empty());
    assert_eq!(recovered_legacy.selected_records_without_status, 0);
    assert_eq!(recovered_legacy.selected_records_without_response_bytes, 0);
    let key = format!("quickscan_jobs:{pid}");
    legacy_qs["fixture_extension"] = serde_json::json!({"version": 2});
    let mut malformed = legacy_qs.clone();
    malformed["pages_crawled"] = serde_json::json!("unknown");
    let mut foreign = legacy_qs.clone();
    foreign["id"] = serde_json::json!("misfiled-job");
    foreign["project_id"] = serde_json::json!("other-project");
    let original = serde_json::json!([malformed, foreign, legacy_qs]);
    store.set_meta(&key, &original.to_string()).unwrap();

    // Simulate fresh daemon startup recovery!
    let recovered_fuzz = AutomateRunner::recover_interrupted_jobs(store.as_ref());
    assert_eq!(recovered_fuzz, 2);
    let fresh_qs = Arc::new(QuickScanRunner::new());
    let recovered_qs = fresh_qs.load_and_recover(store.as_ref());
    assert_eq!(recovered_qs, 1);

    // Interrupted jobs are NEVER marked completed!
    assert_eq!(store.get_fuzz_job(&pid, &get_job_id).unwrap().unwrap().status, "interrupted");
    assert_eq!(store.get_fuzz_job(&pid, &post_job_id).unwrap().unwrap().status, "interrupted");
    assert_eq!(fresh_qs.get_job(&pid, &crashed_qs.id).unwrap().status, "interrupted");

    assert!(fresh_qs.get_job("other-project", "misfiled-job").is_none());
    let saved = store.get_meta(&key).unwrap().unwrap();
    let mut expected = original.clone();
    expected[2]["status"] = serde_json::json!("interrupted");
    expected[2]["phase"] = serde_json::json!("interrupted");
    expected[2]["error_text"] = serde_json::json!("interrupted by node restart");
    assert_eq!(serde_json::from_str::<serde_json::Value>(&saved).unwrap(), expected);
    let second_start = QuickScanRunner::new();
    assert_eq!(second_start.load_and_recover(store.as_ref()), 0);
    assert_eq!(second_start.get_job(&pid, &crashed_qs.id).unwrap().status, "interrupted");
    assert_eq!(store.get_meta(&key).unwrap().unwrap(), saved);

    // Non-idempotent POST job refuses resume without explicit override!
    let refuse_err = runner
        .resume_interrupted_job(Arc::clone(&store), events.clone(), &pid, &post_job_id, false)
        .unwrap_err();
    assert!(refuse_err.contains("non-idempotent POST"), "got: {refuse_err}");

    // Idempotent GET job resumes cleanly from iteration 2 without duplicating 0..2!
    seen_paths.lock().unwrap().clear();
    runner
        .resume_interrupted_job(Arc::clone(&store), events.clone(), &pid, &get_job_id, false)
        .unwrap();
    for _ in 0..100 {
        if store.get_fuzz_job(&pid, &get_job_id).unwrap().unwrap().status == "completed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let get_done = store.get_fuzz_job(&pid, &get_job_id).unwrap().unwrap();
    assert_eq!(get_done.status, "completed");
    assert_eq!(store.list_fuzz_results(&pid, &get_job_id).unwrap().len(), 5);
    let resumed_paths: Vec<String> = seen_paths.lock().unwrap().clone();
    assert_eq!(resumed_paths, vec!["/recover?i=2", "/recover?i=3", "/recover?i=4"]);

    // Explicit `allow_non_idempotent = true` allows resuming the POST job from iteration 1!
    seen_paths.lock().unwrap().clear();
    runner
        .resume_interrupted_job(Arc::clone(&store), events.clone(), &pid, &post_job_id, true)
        .unwrap();
    for _ in 0..100 {
        if store.get_fuzz_job(&pid, &post_job_id).unwrap().unwrap().status == "completed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(store.get_fuzz_job(&pid, &post_job_id).unwrap().unwrap().status, "completed");
    let post_paths: Vec<String> = seen_paths.lock().unwrap().clone();
    assert_eq!(post_paths, vec!["/mutate?i=1", "/mutate?i=2"]);
}

#[tokio::test]
async fn par07_replay_sequences_single_conn_last_byte_sync_h2_burst_and_curl() {
    use spidertron_core::attribution::{new_id, now_ms};
    use spidertron_core::replay_groups::{GroupExecutionMode, ReplayCollection, ReplayGroupStep};
    use spidertron_core::sessions::{ExtractorSource, TokenExtractor};
    use spidertron_proxy::{
        execute_replay_group, load_replay_collections, save_replay_collections,
    };
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. Keep-alive HTTP/1.1 server recording exact TCP peer port + request arrival sequence
    let conn_ports: Arc<StdMutex<Vec<(String, u16)>>> = Arc::new(StdMutex::new(Vec::new()));
    let h1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h1_port = h1_listener.local_addr().unwrap().port();
    {
        let ports_c = Arc::clone(&conn_ports);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, peer)) = h1_listener.accept().await else {
                    break;
                };
                let ports_c = Arc::clone(&ports_c);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let n = match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        while let Some((_, hdr_end, _)) = spidertron_core::http::find_header_end(&buf) {
                            let req_head = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                            let cl: usize = req_head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.eq_ignore_ascii_case("content-length") {
                                        v.trim().parse().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            if buf.len() < hdr_end + cl {
                                break;
                            }
                            let full_req: Vec<u8> = buf.drain(..hdr_end + cl).collect();
                            let req_str = String::from_utf8_lossy(&full_req).to_string();
                            let first = req_str.lines().next().unwrap_or("");
                            let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
                            ports_c.lock().unwrap().push((path.clone(), peer.port()));

                            let (status, body) = if path == "/seq/login" {
                                ("200 OK", r#"{"access_token":"tok-seq-777"}"#.to_string())
                            } else if path == "/seq/protected" {
                                if req_str.contains("Bearer tok-seq-777") {
                                    ("200 OK", r#"{"secret":"granted","step":2}"#.to_string())
                                } else {
                                    ("401 Unauthorized", r#"{"err":"no-token"}"#.to_string())
                                }
                            } else if path == "/seq/verify" {
                                if req_str.contains("granted") {
                                    ("200 OK", "verified-ok".to_string())
                                } else {
                                    ("400 Bad Request", "missing-secret".to_string())
                                }
                            } else {
                                ("200 OK", format!("ok:{path}:peer={}", peer.port()))
                            };
                            let resp = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                                body.len()
                            );
                            if s.write_all(resp.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
    }

    // 2. Prior-knowledge h2c server counting TCP connections & concurrent streams
    let h2_conns = Arc::new(AtomicUsize::new(0));
    let h2_streams = Arc::new(AtomicUsize::new(0));
    let h2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_port = h2_listener.local_addr().unwrap().port();
    {
        let h2_conns_c = Arc::clone(&h2_conns);
        let h2_streams_c = Arc::clone(&h2_streams);
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = h2_listener.accept().await else {
                    break;
                };
                h2_conns_c.fetch_add(1, Ordering::SeqCst);
                let h2_streams_c = Arc::clone(&h2_streams_c);
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(s).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let streams = Arc::clone(&h2_streams_c);
                        tokio::spawn(async move {
                            let idx = streams.fetch_add(1, Ordering::SeqCst) + 1;
                            let path = req.uri().path().to_string();
                            let mut body = req.into_body();
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                            }
                            let resp = http::Response::builder().status(200).body(()).unwrap();
                            if let Ok(mut send) = respond.send_response(resp, false) {
                                let _ = send.send_data(
                                    bytes::Bytes::from(format!("h2-burst:{path}:stream={idx}")),
                                    true,
                                );
                            }
                        });
                    }
                });
            }
        });
    }

    let store: Arc<dyn ProjectStore> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let proj = store.create_project("par07-test", "PAR-07", "fabian").unwrap();
    let pid = proj.id.clone();
    let (events, _) = broadcast::channel::<NodeEvent>(256);
    let attr = ActorAttribution::new("fabian", ActorKind::Agent, None);

    // --- A. Persisted 3-step login -> token extract -> protected -> verify sequence ---
    let seq_col = ReplayCollection {
        id: "seq-auth".into(),
        project_id: pid.clone(),
        name: "Auth Sequence".into(),
        description: "Login -> Extract -> Protected -> Verify".into(),
        execution_mode: GroupExecutionMode::SequentialSeparate,
        follow_redirects: false,
        max_redirects: 5,
        stop_on_failure: true,
        steps: vec![
            ReplayGroupStep {
                id: "s1".into(),
                name: "Login".into(),
                target_host: "127.0.0.1".into(),
                target_port: h1_port,
                use_tls: false,
                raw_request_text: format!(
                    "POST /seq/login HTTP/1.1\r\nHost: 127.0.0.1:{h1_port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                ),
                raw_request_base64: None,
                auto_content_length: true,
                connect_ip: None,
                sni_override: None,
                protocol: Default::default(),
                extractors: vec![TokenExtractor {
                    var_name: "jwt".into(),
                    source: ExtractorSource::ResponseJsonField {
                        path: "access_token".into(),
                    },
                    is_secret: true,
                }],
                require_prev_status_min: None,
                require_prev_status_max: None,
            },
            ReplayGroupStep {
                id: "s2".into(),
                name: "Protected".into(),
                target_host: "127.0.0.1".into(),
                target_port: h1_port,
                use_tls: false,
                raw_request_text: format!(
                    "GET /seq/protected HTTP/1.1\r\nHost: 127.0.0.1:{h1_port}\r\nAuthorization: Bearer {{{{jwt}}}}\r\nConnection: close\r\n\r\n"
                ),
                raw_request_base64: None,
                auto_content_length: false,
                connect_ip: None,
                sni_override: None,
                protocol: Default::default(),
                extractors: vec![TokenExtractor {
                    var_name: "sec".into(),
                    source: ExtractorSource::ResponseJsonField {
                        path: "secret".into(),
                    },
                    is_secret: false,
                }],
                require_prev_status_min: Some(200),
                require_prev_status_max: Some(299),
            },
            ReplayGroupStep {
                id: "s3".into(),
                name: "Verify".into(),
                target_host: "127.0.0.1".into(),
                target_port: h1_port,
                use_tls: false,
                raw_request_text: format!(
                    "POST /seq/verify HTTP/1.1\r\nHost: 127.0.0.1:{h1_port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\nval={{{{sec}}}}"
                ),
                raw_request_base64: None,
                auto_content_length: true,
                connect_ip: None,
                sni_override: None,
                protocol: Default::default(),
                extractors: Vec::new(),
                require_prev_status_min: Some(200),
                require_prev_status_max: Some(299),
            },
        ],
        created_at_ms: now_ms(),
        updated_at_ms: now_ms(),
    };
    save_replay_collections(store.as_ref(), &pid, &[seq_col]).unwrap();
    let reloaded = load_replay_collections(store.as_ref(), &pid);
    assert_eq!(reloaded.len(), 1);

    let seq_res = execute_replay_group(
        Arc::clone(&store),
        events.clone(),
        &pid,
        &reloaded[0],
        attr.clone(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(seq_res.executed_steps, 3);
    assert_eq!(seq_res.results[0].status_code, Some(200));
    assert_eq!(seq_res.results[1].status_code, Some(200));
    assert_eq!(seq_res.results[2].status_code, Some(200));
    assert_eq!(seq_res.final_vars.get("jwt").map(String::as_str), Some("tok-seq-777"));
    assert_eq!(seq_res.final_vars.get("sec").map(String::as_str), Some("granted"));

    // --- B. Single-Connection Sequential mode proves ALL 3 steps ride ONE TCP socket ---
    conn_ports.lock().unwrap().clear();
    let single_col = ReplayCollection {
        id: new_id(),
        project_id: pid.clone(),
        name: "Single Keep-Alive".into(),
        description: String::new(),
        execution_mode: GroupExecutionMode::SequentialSingleConnection,
        follow_redirects: false,
        max_redirects: 0,
        stop_on_failure: true,
        steps: (1..=3)
            .map(|i| ReplayGroupStep {
                id: format!("sc-{i}"),
                name: format!("Step {i}"),
                target_host: "127.0.0.1".into(),
                target_port: h1_port,
                use_tls: false,
                raw_request_text: format!(
                    "GET /single/{i} HTTP/1.1\r\nHost: 127.0.0.1:{h1_port}\r\nConnection: keep-alive\r\n\r\n"
                ),
                raw_request_base64: None,
                auto_content_length: false,
                connect_ip: None,
                sni_override: None,
                protocol: Default::default(),
                extractors: Vec::new(),
                require_prev_status_min: None,
                require_prev_status_max: None,
            })
            .collect(),
        created_at_ms: now_ms(),
        updated_at_ms: now_ms(),
    };
    let sc_res = execute_replay_group(
        Arc::clone(&store),
        events.clone(),
        &pid,
        &single_col,
        attr.clone(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(sc_res.executed_steps, 3);
    let recorded_ports: HashSet<u16> = conn_ports.lock().unwrap().iter().map(|(_, p)| *p).collect();
    assert_eq!(
        recorded_ports.len(),
        1,
        "SequentialSingleConnection MUST reuse exactly 1 TCP connection; saw ports: {recorded_ports:?}"
    );
    assert_eq!(sc_res.results[0].connection_id, sc_res.results[2].connection_id);

    // --- C. Parallel Last-Byte Synchronization opens 4 distinct connections + barrier-releases ---
    conn_ports.lock().unwrap().clear();
    let race_col = ReplayCollection {
        id: new_id(),
        project_id: pid.clone(),
        name: "Last-Byte Race".into(),
        description: String::new(),
        execution_mode: GroupExecutionMode::ParallelLastByteSync,
        follow_redirects: false,
        max_redirects: 0,
        stop_on_failure: false,
        steps: (1..=4)
            .map(|i| ReplayGroupStep {
                id: format!("lb-{i}"),
                name: format!("Race {i}"),
                target_host: "127.0.0.1".into(),
                target_port: h1_port,
                use_tls: false,
                raw_request_text: format!(
                    "POST /race/{i} HTTP/1.1\r\nHost: 127.0.0.1:{h1_port}\r\nContent-Length: 6\r\nConnection: close\r\n\r\nbody={i}"
                ),
                raw_request_base64: None,
                auto_content_length: true,
                connect_ip: None,
                sni_override: None,
                protocol: Default::default(),
                extractors: Vec::new(),
                require_prev_status_min: None,
                require_prev_status_max: None,
            })
            .collect(),
        created_at_ms: now_ms(),
        updated_at_ms: now_ms(),
    };
    let lb_res = execute_replay_group(
        Arc::clone(&store),
        events.clone(),
        &pid,
        &race_col,
        attr.clone(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(lb_res.executed_steps, 4);
    assert!(lb_res.results.iter().all(|r| r.status_code == Some(200)));
    assert!(lb_res.sync_spread_us.is_some());
    let race_ports: HashSet<u16> = conn_ports.lock().unwrap().iter().map(|(_, p)| *p).collect();
    assert_eq!(race_ports.len(), 4, "last-byte sync uses 4 distinct parallel sockets");

    // --- D. Parallel HTTP/2 Single-Packet Burst sends all 4 streams over ONE H2 connection ---
    let h2_col = ReplayCollection {
        id: new_id(),
        project_id: pid.clone(),
        name: "H2 Single-Packet Burst".into(),
        description: String::new(),
        execution_mode: GroupExecutionMode::ParallelH2SinglePacket,
        follow_redirects: false,
        max_redirects: 0,
        stop_on_failure: false,
        steps: (1..=4)
            .map(|i| ReplayGroupStep {
                id: format!("h2-{i}"),
                name: format!("H2 {i}"),
                target_host: "127.0.0.1".into(),
                target_port: h2_port,
                use_tls: false,
                raw_request_text: format!(
                    "POST /h2race/{i} HTTP/1.1\r\nHost: 127.0.0.1:{h2_port}\r\nContent-Length: 4\r\n\r\npay{i}"
                ),
                raw_request_base64: None,
                auto_content_length: true,
                connect_ip: None,
                sni_override: None,
                protocol: Default::default(),
                extractors: Vec::new(),
                require_prev_status_min: None,
                require_prev_status_max: None,
            })
            .collect(),
        created_at_ms: now_ms(),
        updated_at_ms: now_ms(),
    };
    let h2_res = execute_replay_group(
        Arc::clone(&store),
        events.clone(),
        &pid,
        &h2_col,
        attr.clone(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(h2_res.executed_steps, 4);
    assert!(h2_res.results.iter().all(|r| r.status_code == Some(200)));
    assert_eq!(h2_conns.load(Ordering::SeqCst), 1, "all 4 H2 burst streams must ride ONE TCP/H2 connection");
    assert_eq!(h2_streams.load(Ordering::SeqCst), 4);
    assert!(h2_res.sync_spread_us.is_some());

    // Mixed origins in ParallelH2SinglePacket must fail closed with explicit validation error
    let mut bad_mixed = h2_col.clone();
    bad_mixed.steps[1].target_port = h1_port;
    assert!(execute_replay_group(store, events, &pid, &bad_mixed, attr, None)
        .await
        .is_err());
}

#[tokio::test]
async fn par09_payload_generators_processors_recursive_grep_chain_and_concurrency_guard() {
    use spidertron_core::codec::CodecOp;
    use spidertron_core::payloads::{
        FuzzExtractColumn, PayloadProcessor, PayloadSetSpec, PayloadSource,
    };
    use spidertron_proxy::automate::build_fuzz_analysis;
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Loopback target requiring sequential rotating token (`seed-0` -> `tok-1` -> `tok-2` -> `tok-3`)
    let seen_tokens: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_port = listener.local_addr().unwrap().port();
    {
        let seen = Arc::clone(&seen_tokens);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let line = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let path = line.split_whitespace().nth(1).unwrap_or("/");
                    let tok = path.split("tok=").nth(1).unwrap_or("").to_string();
                    seen.lock().unwrap().push(tok.clone());
                    let next = match tok.as_str() {
                        "seed-0" => "tok-1",
                        "tok-1" => "tok-2",
                        "tok-2" => "tok-3",
                        _ => "tok-final",
                    };
                    let body = format!("accepted={tok};next_token={next};score=99");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
    }

    let store: Arc<dyn ProjectStore> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let proj = store.create_project("par09-test", "PAR-09", "fabian").unwrap();
    let pid = proj.id.clone();
    let (events, _) = broadcast::channel::<NodeEvent>(256);
    let runner = Arc::new(AutomateRunner::new());

    let rec_specs = vec![PayloadSetSpec {
        source: PayloadSource::RecursiveGrep {
            initial_value: "seed-0".into(),
            extractor_regex: r"next_token=([a-z0-9-]+)".into(),
            group: 1,
            max_iterations: 4,
        },
        processors: Vec::new(),
    }];

    // 1. RecursiveGrep with concurrency > 1 MUST be rejected!
    let bad = runner.start_job_with_specs(
        Arc::clone(&store),
        events.clone(),
        StartFuzzRequest {
            project_id: pid.clone(),
            name: "bad-conc".into(),
            target_host: "127.0.0.1".into(),
            target_port: app_port,
            use_tls: false,
            attack_mode: AttackMode::Sniper,
            template_raw: format!(
                "GET /chain?tok=§0§ HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
            payload_sets: Vec::new(),
            grep_pattern: String::new(),
            concurrency: 2,
            delay_ms: 0,
            auto_content_length: false,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
            session_id: None,
            pool_id: None,
            require_in_scope: false,
        },
        rec_specs.clone(),
        Vec::new(),
    );
    assert!(bad.is_err(), "RecursiveGrep must reject concurrency > 1");

    // 2. RecursiveGrep with concurrency = 1 chains response-extracted tokens deterministically + extracts columns!
    let chain_job = runner
        .start_job_with_specs(
            Arc::clone(&store),
            events.clone(),
            StartFuzzRequest {
                project_id: pid.clone(),
                name: "token-chain".into(),
                target_host: "127.0.0.1".into(),
                target_port: app_port,
                use_tls: false,
                attack_mode: AttackMode::Sniper,
                template_raw: format!(
                    "GET /chain?tok=§0§ HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"
                )
                .into_bytes(),
                payload_sets: Vec::new(),
                grep_pattern: "score=99".into(),
                concurrency: 1,
                delay_ms: 0,
                auto_content_length: false,
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
                session_id: None,
                pool_id: None,
                require_in_scope: false,
            },
            rec_specs,
            vec![FuzzExtractColumn {
                name: "next_tok".into(),
                pattern: r"next_token=([a-z0-9-]+)".into(),
                group: 1,
            }],
        )
        .unwrap();

    for _ in 0..80 {
        if store.get_fuzz_job(&pid, &chain_job.id).unwrap().unwrap().status == "completed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(store.get_fuzz_job(&pid, &chain_job.id).unwrap().unwrap().status, "completed");
    assert_eq!(
        *seen_tokens.lock().unwrap(),
        vec!["seed-0", "tok-1", "tok-2", "tok-3"]
    );

    let analysis = build_fuzz_analysis(store.as_ref(), &pid, &chain_job.id).unwrap();
    assert_eq!(analysis.len(), 4);
    assert!(analysis.iter().all(|r| r.payload_reflected));
    assert_eq!(
        analysis[0].extracted.get("next_tok").and_then(|v| v.as_deref()),
        Some("tok-1")
    );
    assert_eq!(
        analysis[2].extracted.get("next_tok").and_then(|v| v.as_deref()),
        Some("tok-3")
    );

    // 3. Numbers generator + ordered Prefix -> Base64 processor pipeline!
    seen_tokens.lock().unwrap().clear();
    let proc_job = runner
        .start_job_with_specs(
            Arc::clone(&store),
            events.clone(),
            StartFuzzRequest {
                project_id: pid.clone(),
                name: "proc-pipeline".into(),
                target_host: "127.0.0.1".into(),
                target_port: app_port,
                use_tls: false,
                attack_mode: AttackMode::Sniper,
                template_raw: format!(
                    "GET /proc?tok=§0§ HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"
                )
                .into_bytes(),
                payload_sets: Vec::new(),
                grep_pattern: String::new(),
                concurrency: 2,
                delay_ms: 0,
                auto_content_length: false,
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
                session_id: None,
                pool_id: None,
                require_in_scope: false,
            },
            vec![PayloadSetSpec {
                source: PayloadSource::Numbers {
                    start: 1,
                    end: 3,
                    step: 1,
                    zero_pad_width: 2,
                    hex: false,
                },
                processors: vec![
                    PayloadProcessor::Prefix { value: "id:".into() },
                    PayloadProcessor::Encode {
                        op: CodecOp::Base64Encode,
                    },
                ],
            }],
            Vec::new(),
        )
        .unwrap();
    for _ in 0..80 {
        if store.get_fuzz_job(&pid, &proc_job.id).unwrap().unwrap().status == "completed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let mut got_proc = seen_tokens.lock().unwrap().clone();
    got_proc.sort();
    // Base64("id:01") = "aWQ6MDE=", Base64("id:02") = "aWQ6MDI=", Base64("id:03") = "aWQ6MDM="
    assert_eq!(got_proc, vec!["aWQ6MDE=", "aWQ6MDI=", "aWQ6MDM="]);
}

#[tokio::test]
async fn par19_ws_fragment_reassembly_and_reconnectable_conversation_replay() {
    use spidertron_core::sessions::{CookieEntry, CookieJar, SessionProfile, SessionWorkspace};
    use spidertron_core::ws::WsFrame;
    use spidertron_proxy::{
        load_ws_conversations, replay_ws_conversation, save_session_workspace_raw,
        save_ws_conversations, WsConversation, WsConversationStep,
    };
    use std::collections::BTreeMap;

    // Loopback RFC 6455 server:
    // - Requires Cookie: auth=ws-valid (returns 403 otherwise!)
    // - Replies to each client message with a 2-frame fragmented message + interleaved Pong!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                if !req_str.contains("auth=ws-valid") {
                    let _ = s
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndenied")
                        .await;
                    return;
                }
                let _ = s
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                    )
                    .await;
                let mut rbuf = Vec::new();
                let mut tmp = [0u8; 2048];
                while let Ok(k) = s.read(&mut tmp).await {
                    if k == 0 {
                        break;
                    }
                    rbuf.extend_from_slice(&tmp[..k]);
                    while let Ok((f, consumed)) = WsFrame::decode(&rbuf) {
                        rbuf.drain(..consumed);
                        if f.opcode == 0x8 {
                            return;
                        }
                        let txt = String::from_utf8_lossy(&f.payload).to_string();
                        // Send fragmented 2-part reply with an interleaved ping in between!
                        let p1 = WsFrame {
                            fin: false,
                            rsv: 0,
                            opcode: 0x1,
                            masked: false,
                            masking_key: None,
                            payload: format!("echo[").into_bytes(),
                        };
                        let ping = WsFrame {
                            fin: true,
                            rsv: 0,
                            opcode: 0x9,
                            masked: false,
                            masking_key: None,
                            payload: b"hb".to_vec(),
                        };
                        let p2 = WsFrame {
                            fin: true,
                            rsv: 0,
                            opcode: 0x0,
                            masked: false,
                            masking_key: None,
                            payload: format!("{txt}]").into_bytes(),
                        };
                        let _ = s.write_all(&p1.encode()).await;
                        let _ = s.write_all(&ping.encode()).await;
                        let _ = s.write_all(&p2.encode()).await;
                    }
                }
            });
        }
    });

    let store: Arc<dyn ProjectStore> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let (events, _) = broadcast::channel(64);
    let project = store.create_project("par19-ws", "ws test", "fabian").unwrap();
    let pid = project.id;

    // Seed PAR-08 authenticated session cookie jar
    let mut jar = CookieJar::default();
    jar.cookies.push(CookieEntry {
        name: "auth".into(),
        value: "ws-valid".into(),
        domain: "127.0.0.1".into(),
        path: "/".into(),
        secure: false,
        http_only: true,
        expires_at_ms: None,
    });
    let workspace = SessionWorkspace {
        environments: Vec::new(),
        sessions: vec![SessionProfile {
            id: "ws-auth-sess".into(),
            name: "WS Auth".into(),
            description: String::new(),
            enabled: true,
            vars: Vec::new(),
            cookie_jar: jar,
            auth_headers: Vec::new(),
        }],
        rules: Vec::new(),
    };
    save_session_workspace_raw(store.as_ref(), &pid, &workspace).unwrap();

    // 1. Save an authenticated WebSocket conversation and verify persistence
    let mut vars = BTreeMap::new();
    vars.insert("room".into(), "alpha".into());
    let conv = WsConversation {
        id: "conv-1".into(),
        project_id: pid.clone(),
        name: "Authenticated Chat Replay".into(),
        target_host: "127.0.0.1".into(),
        target_port: ws_port,
        use_tls: false,
        handshake_raw_base64: String::new(),
        handshake_text: format!(
            "GET /ws/{{{{room}}}} HTTP/1.1\r\nHost: 127.0.0.1:{ws_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ),
        session_id: Some("ws-auth-sess".into()),
        source_exchange_id: None,
        variables: vars,
        steps: vec![WsConversationStep {
            label: "join".into(),
            opcode: 0x1,
            fin: true,
            payload_text: Some("join:{{room}}".into()),
            payload_base64: None,
            delay_ms: 0,
            expect_reply_frames: 3, // p1 + interleaved ping + p2
        }],
        read_timeout_ms: 1000,
        created_at_ms: 1_700_000_000_000,
    };
    save_ws_conversations(store.as_ref(), &pid, &[conv.clone()]).unwrap();
    assert_eq!(load_ws_conversations(store.as_ref(), &pid).len(), 1);

    // 2. Reconnect and replay independently (even with no pre-existing live proxy tunnel!)
    let res = replay_ws_conversation(
        Arc::clone(&store),
        events.clone(),
        &conv,
        ActorAttribution::new("fabian", ActorKind::Agent, None),
    )
    .await
    .unwrap();
    assert_eq!(res.replay_mode, "independent_reconnect");
    assert!(res.connected, "err={}", res.error_text);
    assert_eq!(res.handshake_status, Some(101));
    assert_eq!(res.sent_frames, 1);
    assert_eq!(res.received_frames, 3);
    assert_eq!(res.raw_frames.len(), 4);

    // Reassembled view preserves the interleaved ping AND combines the 2-frame server reply!
    assert!(res
        .reassembled_messages
        .iter()
        .any(|m| m.message_type == "ping" && m.payload_text.as_deref() == Some("hb")));
    let echoed = res
        .reassembled_messages
        .iter()
        .find(|m| m.message_type == "text" && m.fragmented)
        .expect("expected fragmented server reply message");
    assert_eq!(echoed.payload_text.as_deref(), Some("echo[join:alpha]"));
    assert_eq!(echoed.frame_indices.len(), 2);

    // Exchange is logged distinctly with `ws-replay` tag + `/ws/alpha` interpolated path
    let ex = store.get_exchange(&pid, &res.exchange_id).unwrap().unwrap();
    assert!(ex.summary.is_websocket);
    assert_eq!(ex.summary.path, "/ws/alpha");
    assert!(ex.summary.tags.iter().any(|t| t == "ws-replay"));

    // 3. Unauthenticated reconnect fails cleanly (403) without panicking, and still records exchange!
    let mut unauth = conv.clone();
    unauth.session_id = None;
    let bad = replay_ws_conversation(
        Arc::clone(&store),
        events.clone(),
        &unauth,
        ActorAttribution::new("fabian", ActorKind::Agent, None),
    )
    .await
    .unwrap();
    assert!(!bad.connected);
    assert_eq!(bad.handshake_status, Some(403));
    assert!(bad.error_text.contains("403"));
    let bad_ex = store.get_exchange(&pid, &bad.exchange_id).unwrap().unwrap();
    assert_eq!(bad_ex.summary.attempt_state, "failed");
    assert_eq!(bad_ex.summary.failure_stage, "ws_handshake");

    srv.abort();
}

#[tokio::test]
async fn par16_multi_identity_authz_matrix_distinguishes_violations_shared_access_and_unknown_policy() {
    use spidertron_core::sessions::{CookieEntry, CookieJar, SessionProfile, SessionWorkspace};
    use spidertron_proxy::{
        load_authz_matrices, run_authz_matrix, save_authz_matrices, save_session_workspace_raw,
        AuthzEndpointRow, AuthzIdentityColumn, AuthzMatrixSpec, ExpectedAccess,
    };
    use std::collections::BTreeMap;

    // Multi-role/tenant fixture:
    // - `/tenant/alice/secret`: BUG — accessible by BOTH alice AND bob (cross-tenant leak!), 401 for anon
    // - `/shared/catalog`: legitimate shared resource accessible to alice, bob, and anon
    // - `/admin/audit`: returns HTTP 200 `{"error":"forbidden"}` for bob (soft-200 denial — MUST NOT become violation!) and real audit log for admin
    // - `/beta/status`: unknown policy endpoint
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_port = listener.local_addr().unwrap().port();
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
                let who = if req.contains("sid=alice") {
                    "alice"
                } else if req.contains("sid=bob") {
                    "bob"
                } else if req.contains("sid=admin") {
                    "admin"
                } else {
                    "anon"
                };

                let (status, body) = match target {
                    "/tenant/alice/secret" => {
                        if who == "alice" || who == "bob" {
                            (200, "{\"owner\":\"alice@tenant.local\",\"balance\":9001,\"iban\":\"DE8937040044\"}")
                        } else {
                            (401, "{\"error\":\"login required\"}")
                        }
                    }
                    "/shared/catalog" => (200, "{\"items\":[\"widget-a\",\"widget-b\"]}"),
                    "/admin/audit" => {
                        if who == "admin" {
                            (200, "{\"audit_entries\":[\"root-login\",\"key-rotate\",\"policy-edit\"],\"secret_audit\":\"AUDIT-CONFIDENTIAL\"}")
                        } else {
                            // Soft HTTP 200 error response!
                            (200, "{\"ok\":false,\"message\":\"insufficient privileges\"}")
                        }
                    }
                    _ => (200, "{\"beta\":true}"),
                };
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let store: Arc<dyn ProjectStore> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let (events, _) = broadcast::channel(64);
    let project = store.create_project("par16-authz", "authz matrix", "fabian").unwrap();
    let pid = project.id;

    let make_sess = |id: &str, name: &str, cookie_val: &str| {
        let mut jar = CookieJar::default();
        jar.cookies.push(CookieEntry {
            name: "sid".into(),
            value: cookie_val.into(),
            domain: "127.0.0.1".into(),
            path: "/".into(),
            secure: false,
            http_only: true,
            expires_at_ms: None,
        });
        SessionProfile {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            enabled: true,
            vars: Vec::new(),
            cookie_jar: jar,
            auth_headers: Vec::new(),
        }
    };

    let ws = SessionWorkspace {
        environments: Vec::new(),
        sessions: vec![
            make_sess("sess-alice", "Alice", "alice"),
            make_sess("sess-bob", "Bob", "bob"),
            make_sess("sess-admin", "Admin", "admin"),
        ],
        rules: Vec::new(),
    };
    save_session_workspace_raw(store.as_ref(), &pid, &ws).unwrap();

    let mut pol_secret = BTreeMap::new();
    pol_secret.insert("anon".into(), ExpectedAccess::Deny);
    pol_secret.insert("alice".into(), ExpectedAccess::Allow);
    pol_secret.insert("bob".into(), ExpectedAccess::Deny);

    let mut pol_shared = BTreeMap::new();
    pol_shared.insert("anon".into(), ExpectedAccess::Allow);
    pol_shared.insert("alice".into(), ExpectedAccess::Allow);
    pol_shared.insert("bob".into(), ExpectedAccess::Allow);

    let mut pol_admin = BTreeMap::new();
    pol_admin.insert("admin".into(), ExpectedAccess::Allow);
    pol_admin.insert("bob".into(), ExpectedAccess::Deny);
    pol_admin.insert("anon".into(), ExpectedAccess::Deny);

    let matrix = AuthzMatrixSpec {
        id: "mtx-1".into(),
        project_id: pid.clone(),
        name: "Multi-Tenant Access Policy".into(),
        identities: vec![
            AuthzIdentityColumn { name: "anon".into(), role: "anonymous".into(), session_id: None },
            AuthzIdentityColumn { name: "alice".into(), role: "user".into(), session_id: Some("sess-alice".into()) },
            AuthzIdentityColumn { name: "bob".into(), role: "user".into(), session_id: Some("sess-bob".into()) },
            AuthzIdentityColumn { name: "admin".into(), role: "admin".into(), session_id: Some("sess-admin".into()) },
        ],
        endpoints: vec![
            AuthzEndpointRow {
                id: "ep-secret".into(),
                label: "Alice Private Record".into(),
                target_host: "127.0.0.1".into(),
                target_port: app_port,
                use_tls: false,
                // Deliberately include stale Cookie: sid=alice to prove strip_auth_headers prevents contamination!
                raw_request_template: format!(
                    "GET /tenant/alice/secret HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nCookie: sid=alice\r\nConnection: close\r\n\r\n"
                ),
                baseline_identity: Some("alice".into()),
                expected_policy: pol_secret,
                sensitive_markers: vec!["alice@tenant.local".into()],
            },
            AuthzEndpointRow {
                id: "ep-shared".into(),
                label: "Shared Catalog".into(),
                target_host: "127.0.0.1".into(),
                target_port: app_port,
                use_tls: false,
                raw_request_template: format!(
                    "GET /shared/catalog HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"
                ),
                baseline_identity: Some("alice".into()),
                expected_policy: pol_shared,
                sensitive_markers: Vec::new(),
            },
            AuthzEndpointRow {
                id: "ep-admin".into(),
                label: "Admin Audit Soft-200".into(),
                target_host: "127.0.0.1".into(),
                target_port: app_port,
                use_tls: false,
                raw_request_template: format!(
                    "GET /admin/audit HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"
                ),
                baseline_identity: Some("admin".into()),
                expected_policy: pol_admin,
                sensitive_markers: vec!["AUDIT-CONFIDENTIAL".into()],
            },
            AuthzEndpointRow {
                id: "ep-beta".into(),
                label: "Beta Unknown Policy".into(),
                target_host: "127.0.0.1".into(),
                target_port: app_port,
                use_tls: false,
                raw_request_template: format!(
                    "GET /beta/status HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nConnection: close\r\n\r\n"
                ),
                baseline_identity: None,
                expected_policy: BTreeMap::new(),
                sensitive_markers: Vec::new(),
            },
        ],
        pool_id: None,
        created_at_ms: 1_700_000_000_000,
    };

    // Persist and reload matrix to verify restart survival
    save_authz_matrices(store.as_ref(), &pid, &[matrix]).unwrap();
    let loaded = load_authz_matrices(store.as_ref(), &pid);
    assert_eq!(loaded.len(), 1);

    let res = run_authz_matrix(
        Arc::clone(&store),
        events.clone(),
        &loaded[0],
        ActorAttribution::new("fabian", ActorKind::Agent, None),
    )
    .await
    .unwrap();

    assert_eq!(res.total_cells, 16);
    // 1. Bob accessing Alice's private record -> policy_violation!
    let bob_secret = res.cells.iter().find(|c| c.endpoint_id == "ep-secret" && c.identity_name == "bob").unwrap();
    assert_eq!(bob_secret.verdict, "policy_violation", "rationale={}", bob_secret.rationale);
    assert!(bob_secret.matched_sensitive_markers.contains(&"alice@tenant.local".to_string()));
    // 2. Anon accessing Alice's private record got 401 (proving stale Cookie: sid=alice was stripped!) -> compliant!
    let anon_secret = res.cells.iter().find(|c| c.endpoint_id == "ep-secret" && c.identity_name == "anon").unwrap();
    assert_eq!(anon_secret.status_code, Some(401));
    assert_eq!(anon_secret.verdict, "compliant");
    // 3. Legitimate shared access -> compliant!
    let bob_shared = res.cells.iter().find(|c| c.endpoint_id == "ep-shared" && c.identity_name == "bob").unwrap();
    assert_eq!(bob_shared.verdict, "compliant");
    // 4. Soft HTTP 200 denial on /admin/audit -> review_required (NEVER false policy_violation!)
    let bob_admin = res.cells.iter().find(|c| c.endpoint_id == "ep-admin" && c.identity_name == "bob").unwrap();
    assert_eq!(bob_admin.status_code, Some(200));
    assert_eq!(bob_admin.verdict, "review_required");
    // 5. Unknown policy stays explicitly unknown_policy!
    let alice_beta = res.cells.iter().find(|c| c.endpoint_id == "ep-beta" && c.identity_name == "alice").unwrap();
    assert_eq!(alice_beta.verdict, "unknown_policy");

    srv.abort();
}

struct ProgressRun {
    stats: spidertron_proxy::quickscan::QuickScanProgressStats,
    elapsed: std::time::Duration,
    job: spidertron_proxy::QuickScanJobRecord,
    saved: spidertron_proxy::QuickScanJobRecord,
    published: Vec<spidertron_proxy::QuickScanJobRecord>,
}

impl ProgressRun {
    /// Publication work of one finished job: counts, sizes and elapsed time only.
    fn measurement(&self, scenario: &str, publication: &str) -> serde_json::Value {
        serde_json::json!({
            "scenario": scenario, "publication": publication, "status": self.job.status,
            "elapsed_ms": self.elapsed.as_millis() as u64, "updates": self.stats.updates,
            "report_saves": self.stats.report_saves, "report_bytes": self.stats.report_bytes,
            "events": self.stats.events,
            "final_report_bytes": serde_json::to_string(&self.saved).unwrap().len(),
            "audit_coverage_records": self.job.audit_check_coverage.len(),
        })
    }
}

fn progress_fixture_store(host: &str) -> (Arc<dyn ProjectStore>, String) {
    let store: Arc<dyn ProjectStore> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let project = store.create_project("progress-checkpoints", "PERF-05", "fabian").unwrap();
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project.id.clone(), rule_type: ScopeRuleType::Include, scheme: None,
        host_pattern: host.into(), port: None, path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "fabian").unwrap();
    (store, project.id)
}

async fn finish_progress_run(
    runner: Arc<spidertron_proxy::QuickScanRunner>,
    store: Arc<dyn ProjectStore>,
    mut feed: broadcast::Receiver<NodeEvent>,
    started: std::time::Instant,
    job: spidertron_proxy::QuickScanJobRecord,
) -> ProgressRun {
    let deadline = started + std::time::Duration::from_secs(180);
    let job = loop {
        let live = runner.get_job(&job.project_id, &job.id).unwrap();
        if live.status != "running" {
            break live;
        }
        assert!(std::time::Instant::now() < deadline, "job still running: {live:?}");
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    };
    let elapsed = started.elapsed();
    let stats = runner.progress_stats();
    let saved = serde_json::from_str(&store.crawl_report(&job.project_id, &job.id).unwrap().unwrap()).unwrap();
    let mut published = Vec::new();
    loop {
        match feed.try_recv() {
            Ok(NodeEvent::QuickScanUpdated(snapshot)) => published.push(snapshot),
            Ok(_) => {}
            Err(broadcast::error::TryRecvError::Lagged(missed)) => panic!("event feed dropped {missed} events"),
            Err(_) => break,
        }
    }
    ProgressRun { stats, elapsed, job, saved, published }
}

/// Passive audit of recorded responses: one progress update per item and no target traffic.
async fn audit_recorded_responses(runner: spidertron_proxy::QuickScanRunner, items: usize) -> ProgressRun {
    use spidertron_core::sitemap::SiteMapNodeKind;
    use spidertron_proxy::{AuditLevel, SelectedAuditTarget, StartSelectedAuditRequest};
    use spidertron_store::NewExchange;
    let (store, project) = progress_fixture_store("recorded.test");
    let body = "<!doctype html><title>item</title><p>recorded</p>";
    let mut exchange = NewExchange {
        id: new_id(), project_id: project.clone(), scheme: "http".into(), host: "recorded.test".into(),
        port: 80, method: "GET".into(), path: String::new(), query: String::new(), http_version: "HTTP/1.1".into(),
        status_code: Some(200), content_type: "text/html".into(), duration_ms: 1, req_raw: Vec::new(),
        resp_raw: format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes(),
        req_original_raw: vec![], resp_original_raw: vec![], interim_responses_raw: vec![], req_headers: vec![],
        resp_headers: vec![spidertron_core::http::RawHeader { name: "Content-Type".into(), value: "text/html".into() }],
        source: TrafficSource::Proxy, attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
        parent_exchange_id: None, in_scope: true, intercepted: false, modified: false, is_websocket: false,
        tags: vec![], notes: String::new(), error_text: String::new(), attempt_state: "completed".into(),
        failure_stage: String::new(), transforms: vec![], truncated: false, created_at_ms: now_ms(),
    };
    for item in 0..items {
        exchange.id = new_id();
        exchange.path = format!("/items/{item}");
        exchange.req_raw = format!("GET /items/{item} HTTP/1.1\r\nHost: recorded.test\r\n\r\n").into_bytes();
        store.insert_exchange(&exchange).unwrap();
    }
    let (events, feed) = broadcast::channel::<NodeEvent>(items * 8 + 256);
    let runner = Arc::new(runner);
    let started = std::time::Instant::now();
    let job = runner.start_selected_audit(Arc::clone(&store), events, StartSelectedAuditRequest {
        project_id: project,
        target: SelectedAuditTarget {
            node_id: "http://recorded.test:80".into(), kind: SiteMapNodeKind::Host, scheme: "http".into(),
            host: "recorded.test".into(), port: 80, path: "/".into(),
        },
        audit_level: AuditLevel::Passive, max_audit_items: 5000, max_audit_requests: 5000,
        requests_per_second: None, allow_state_changing: false,
        attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
    }).unwrap();
    finish_progress_run(runner, store, feed, started, job).await
}

/// The final report and event stream are the same with and without checkpoints, while
/// the number of saved and broadcast snapshots follows elapsed time instead of item count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn selected_audit_progress_checkpoints_bound_report_writes_and_keep_the_final_report() {
    use spidertron_proxy::quickscan::PROGRESS_CHECKPOINT_INTERVAL;
    use spidertron_proxy::QuickScanRunner;
    const ITEMS: usize = 400;
    // A zero interval publishes every update, as releases before progress checkpoints did.
    let every_update = audit_recorded_responses(
        QuickScanRunner::new().with_progress_interval(std::time::Duration::ZERO), ITEMS).await;
    let checkpointed = audit_recorded_responses(QuickScanRunner::new(), ITEMS).await;
    println!("{}", every_update.measurement("recorded_passive_audit", "every_update"));
    println!("{}", checkpointed.measurement("recorded_passive_audit", "checkpointed"));

    for run in [&every_update, &checkpointed] {
        assert_eq!(run.job.status, "completed", "{:?}", run.job);
        assert_eq!((run.job.audit_items_done, run.job.passive_responses_submitted), (ITEMS as u32, ITEMS as u32));
        // The saved report is the live record, and subscribers saw the terminal snapshot last.
        assert_eq!(serde_json::to_value(&run.saved).unwrap(), serde_json::to_value(&run.job).unwrap());
        let last = run.published.last().unwrap();
        assert_eq!(serde_json::to_value(last).unwrap(), serde_json::to_value(&run.job).unwrap());
        assert!(run.published.windows(2).all(|pair| pair[0].audit_items_done <= pair[1].audit_items_done
            && pair[0].finished_at_ms.is_none()));
        assert!(run.stats.updates >= ITEMS as u64);
        // The job start event precedes the snapshots published by progress updates.
        assert_eq!(run.published.len() as u64, run.stats.events + 1);
    }
    // Both runs audit the same records, so their results match apart from identity and time.
    assert_eq!(every_update.stats.updates, checkpointed.stats.updates);
    assert_eq!(every_update.job.findings_count, checkpointed.job.findings_count);
    assert_eq!(serde_json::to_value(&every_update.job.passive_check_coverage).unwrap()["0"]["responses_inspected"],
        serde_json::to_value(&checkpointed.job.passive_check_coverage).unwrap()["0"]["responses_inspected"]);

    // Baseline: one saved report and one event per update, plus the initial record.
    assert_eq!(every_update.stats.report_saves, every_update.stats.updates + 1);
    assert_eq!(every_update.stats.events, every_update.stats.updates);
    // Checkpointed: the initial record, the first update, one snapshot per elapsed interval and
    // the terminal state. A slow host raises this limit by taking longer; item count never does.
    let intervals = (checkpointed.elapsed.as_millis() / PROGRESS_CHECKPOINT_INTERVAL.as_millis()) as u64;
    assert!(checkpointed.stats.report_saves <= intervals + 3, "{:?} in {:?}", checkpointed.stats, checkpointed.elapsed);
    assert!(checkpointed.stats.events <= intervals + 2, "{:?} in {:?}", checkpointed.stats, checkpointed.elapsed);
}

/// Opt-in measurement of a crawl with a growing active-audit ledger on a loopback target.
/// Prints one JSON record per publication mode. Elapsed time is informational.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement: run with --ignored --nocapture"]
async fn profile_quickscan_progress_checkpoints() {
    use spidertron_proxy::{AuditLevel, QuickScanRunner, StartQuickScanRequest};
    const PAGES: usize = 150;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let Ok(Some(request)) = read_raw_http_request(&mut socket, &mut buffer).await else {
                    return;
                };
                let line = String::from_utf8_lossy(request.split(|byte| *byte == b'\r').next().unwrap_or_default()).to_string();
                let path = line.split(' ').nth(1).unwrap_or("/");
                let (status, body) = if path == "/" {
                    ("200 OK", (0..PAGES).map(|page|
                        format!("<a href=\"/item/{page}?a=1&amp;b=2&amp;c=3&amp;d=4&amp;e=5&amp;f=6\">{page}</a>")).collect::<String>())
                } else if path.starts_with("/item/") {
                    ("200 OK", "<!doctype html><title>item</title><p>fixed</p>".to_string())
                } else {
                    ("404 Not Found", String::new())
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });

    for (publication, runner) in [
        ("every_update", QuickScanRunner::new().with_progress_interval(std::time::Duration::ZERO)),
        ("checkpointed", QuickScanRunner::new()),
    ] {
        let (store, project) = progress_fixture_store("127.0.0.1");
        let (events, feed) = broadcast::channel::<NodeEvent>(65_536);
        let runner = Arc::new(runner);
        let started = std::time::Instant::now();
        let job = runner.start_job(Arc::clone(&store), events, StartQuickScanRequest {
            project_id: project, target: format!("http://127.0.0.1:{port}/"), branch_path_prefix: None,
            additional_seed_urls: Vec::new(), include_subdomains: false, max_pages: PAGES as u32 + 40,
            max_audit_requests: 5000, max_depth: 1, concurrency: 4, delay_ms: 0, mode: Default::default(),
            engine: Default::default(), allow_state_changing: false, audit_level: AuditLevel::BasicActive,
            requests_per_second: None, attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
            session_id: None, pool_id: None,
        }).unwrap();
        let run = finish_progress_run(runner, store, feed, started, job).await;
        assert_eq!(run.job.status, "completed", "{:?}", run.job.error_text);
        // Three checks on six query fields of each page, and on one field of the queryless root.
        assert_eq!(run.job.audit_requests_sent as usize, PAGES * 18 + 3);
        assert_eq!(run.job.audit_check_coverage.len(), PAGES * 18 + 3);
        assert_eq!(serde_json::to_value(&run.saved).unwrap(), serde_json::to_value(&run.job).unwrap());
        println!("{}", run.measurement("crawl_basic_active_150_pages", publication));
    }
    target.abort();
}

#[tokio::test]
async fn par09_wordlist_file_payloads_reach_the_target_as_exact_bytes() {
    use spidertron_core::payloads::{PayloadSetSpec, PayloadSource};
    use std::sync::Mutex as StdMutex;

    // 600 lines pass two recorded offsets of the line index. Three lines are not UTF-8.
    let mut words: Vec<Vec<u8>> = (0..600).map(|n| format!("word-{n}").into_bytes()).collect();
    words[3] = b"\xff\xfe\x80".to_vec();
    words[299] = b"caf\xe9".to_vec();
    words[599] = b"\xc0\xafetc".to_vec();
    let dir = std::env::temp_dir().join(format!("spidertron-par09-wordlist-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("words.txt");
    // Mixed CRLF and LF endings, and no line feed after the last line.
    let mut file = Vec::new();
    for (n, word) in words.iter().enumerate() {
        file.extend_from_slice(word);
        if n + 1 < words.len() {
            file.extend_from_slice(if n % 2 == 0 { b"\r\n" } else { b"\n" });
        }
    }
    std::fs::write(&path, &file).unwrap();

    // The target records the bytes between the fixed parts of each request line.
    let seen: Arc<StdMutex<Vec<Vec<u8>>>> = Arc::new(StdMutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    {
        let seen = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let (mut head, mut buffer) = (Vec::new(), [0u8; 1024]);
                    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                        let read = stream.read(&mut buffer).await.unwrap_or(0);
                        if read == 0 {
                            break;
                        }
                        head.extend_from_slice(&buffer[..read]);
                    }
                    let line = head.split(|&byte| byte == b'\r').next().unwrap_or_default();
                    let item = line
                        .strip_prefix(b"GET /probe?item=")
                        .and_then(|rest| rest.strip_suffix(b" HTTP/1.1"))
                        .unwrap_or(b"<another request line>");
                    seen.lock().unwrap().push(item.to_vec());
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                });
            }
        });
    }

    let store: Arc<dyn ProjectStore> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let pid = store.create_project("par09-wordlist", "PAR-09", "fabian").unwrap().id;
    let (events, _) = broadcast::channel::<NodeEvent>(256);
    let runner = Arc::new(AutomateRunner::new());
    let request = |name: &str| StartFuzzRequest {
        project_id: pid.clone(),
        name: name.into(),
        target_host: "127.0.0.1".into(),
        target_port: port,
        use_tls: false,
        attack_mode: AttackMode::Sniper,
        template_raw: format!("GET /probe?item=\u{a7}x\u{a7} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").into_bytes(),
        payload_sets: Vec::new(),
        grep_pattern: String::new(),
        concurrency: 4,
        delay_ms: 0,
        auto_content_length: false,
        attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
        session_id: None,
        pool_id: None,
        require_in_scope: false,
    };
    let specs = |path: &std::path::Path| {
        vec![PayloadSetSpec { source: PayloadSource::wordlist_file(path.to_str().unwrap()), processors: Vec::new() }]
    };

    // A missing wordlist is refused before any request is sent.
    let refused = runner.start_job_with_specs(Arc::clone(&store), events.clone(), request("missing"), specs(&dir.join("absent.txt")), Vec::new());
    assert!(refused.unwrap_err().contains("absent.txt"));

    let job = runner
        .start_job_with_specs(Arc::clone(&store), events.clone(), request("wordlist"), specs(&path), Vec::new())
        .unwrap();
    assert_eq!(job.total_requests, 600);
    for _ in 0..3000 {
        if store.get_fuzz_job(&pid, &job.id).unwrap().unwrap().status == "completed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let finished = store.get_fuzz_job(&pid, &job.id).unwrap().unwrap();
    assert_eq!((finished.status.as_str(), finished.completed_requests), ("completed", 600));

    // Every line arrived once, byte for byte, and nothing else did.
    let mut received = seen.lock().unwrap().clone();
    received.sort();
    let mut expected = words.clone();
    expected.sort();
    assert!(received == expected, "{} requests, {} lines", received.len(), expected.len());

    // The saved request of a non-UTF-8 line holds the same bytes.
    let results = store.list_fuzz_results(&pid, &job.id).unwrap();
    assert_eq!(results.len(), 600);
    for (iteration, word) in [(3, &words[3]), (299, &words[299]), (599, &words[599])] {
        let result = results.iter().find(|result| result.iteration == iteration).unwrap();
        let saved = store.get_exchange(&pid, result.exchange_id.as_deref().unwrap()).unwrap().unwrap();
        let line = [b"GET /probe?item=", word.as_slice(), b" HTTP/1.1\r\n"].concat();
        assert!(saved.req_raw.starts_with(&line), "iteration {iteration}: {:?}", &saved.req_raw[..line.len().min(saved.req_raw.len())]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn par09_unreadable_wordlist_pauses_the_job_and_resume_sends_the_rest() {
    use spidertron_core::payloads::{PayloadSetSpec, PayloadSource};
    use spidertron_proxy::automate::load_fuzz_checkpoint;
    use std::sync::Mutex as StdMutex;

    let dir = std::env::temp_dir().join(format!("spidertron-par09-wordlist-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("words.txt");
    let words = b"one\ntwo\nthree\nfour\nfive\nsix\n";
    std::fs::write(&path, words).unwrap();

    // The target reports the third request and holds its response until released.
    let seen: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
    let (arrived, mut third_arrived) = tokio::sync::mpsc::unbounded_channel::<()>();
    let release = Arc::new(tokio::sync::Notify::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    {
        let (seen, release) = (Arc::clone(&seen), Arc::clone(&release));
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let (seen, release, arrived) = (Arc::clone(&seen), Arc::clone(&release), arrived.clone());
                tokio::spawn(async move {
                    let (mut head, mut buffer) = (Vec::new(), [0u8; 1024]);
                    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                        let read = stream.read(&mut buffer).await.unwrap_or(0);
                        if read == 0 {
                            break;
                        }
                        head.extend_from_slice(&buffer[..read]);
                    }
                    let line = String::from_utf8_lossy(&head).lines().next().unwrap_or_default().to_string();
                    let item = line.trim_start_matches("GET /probe?item=").trim_end_matches(" HTTP/1.1").to_string();
                    let third = item == "three";
                    seen.lock().unwrap().push(item);
                    if third {
                        let _ = arrived.send(());
                        release.notified().await;
                    }
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                });
            }
        });
    }

    let store: Arc<dyn ProjectStore> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let pid = store.create_project("par09-wordlist-pause", "PAR-09", "fabian").unwrap().id;
    let (events, _) = broadcast::channel::<NodeEvent>(256);
    let runner = Arc::new(AutomateRunner::new());
    let job = runner
        .start_job_with_specs(
            Arc::clone(&store),
            events.clone(),
            StartFuzzRequest {
                project_id: pid.clone(),
                name: "wordlist-pause".into(),
                target_host: "127.0.0.1".into(),
                target_port: port,
                use_tls: false,
                attack_mode: AttackMode::Sniper,
                template_raw: format!("GET /probe?item=\u{a7}x\u{a7} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").into_bytes(),
                payload_sets: Vec::new(),
                grep_pattern: String::new(),
                concurrency: 1,
                delay_ms: 0,
                auto_content_length: false,
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
                session_id: None,
                pool_id: None,
                require_in_scope: false,
            },
            vec![PayloadSetSpec { source: PayloadSource::wordlist_file(path.to_str().unwrap()), processors: Vec::new() }],
            Vec::new(),
        )
        .unwrap();
    async fn settled(store: &Arc<dyn ProjectStore>, pid: &str, job_id: &str) -> (String, i64) {
        for _ in 0..1500 {
            let job = store.get_fuzz_job(pid, job_id).unwrap().unwrap();
            if job.status != "running" {
                return (job.status, job.completed_requests);
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        ("running".into(), -1)
    }
    let pause_reason = |store: &Arc<dyn ProjectStore>| {
        load_fuzz_checkpoint(store.as_ref(), &job.id).unwrap().pause_reason.unwrap_or_default()
    };

    // The wordlist disappears while the third request is in flight.
    third_arrived.recv().await.unwrap();
    std::fs::remove_file(&path).unwrap();
    release.notify_one();
    assert_eq!(settled(&store, &pid, &job.id).await, ("paused".into(), 3));
    let reason = pause_reason(&store);
    assert!(reason.starts_with("payload source failed: ") && reason.contains("words.txt"), "{reason}");
    assert_eq!(*seen.lock().unwrap(), ["one", "two", "three"]);

    // Resuming without the file pauses again and sends nothing.
    runner.resume_interrupted_job(Arc::clone(&store), events.clone(), &pid, &job.id, false).unwrap();
    assert_eq!(settled(&store, &pid, &job.id).await, ("paused".into(), 3));
    assert!(pause_reason(&store).contains("words.txt"));
    assert_eq!(seen.lock().unwrap().len(), 3);

    // With the file back, the job sends the remaining lines once each.
    std::fs::write(&path, words).unwrap();
    runner.resume_interrupted_job(Arc::clone(&store), events.clone(), &pid, &job.id, false).unwrap();
    assert_eq!(settled(&store, &pid, &job.id).await, ("completed".into(), 6));
    assert_eq!(*seen.lock().unwrap(), ["one", "two", "three", "four", "five", "six"]);
    assert_eq!(pause_reason(&store), "");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn sql_union_confirmation_finds_context_and_columns_on_real_sqlite_and_rejects_controls() {
    use spidertron_proxy::{run_sql_union_confirmation, SqlUnionRequest, SqlUnionStatus};

    fn decode_query(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let Ok(decoded) = u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16) {
                    out.push(decoded);
                    i += 3;
                    continue;
                }
            }
            out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    // Prints the selected columns of every row, or the database error.
    fn rows(conn: &rusqlite::Connection, sql: &str, bound: Option<&str>, shown: &[usize]) -> Result<String, String> {
        let mut statement = conn.prepare(sql).map_err(|error| error.to_string())?;
        let mut out = String::new();
        let mut result = match bound {
            Some(value) => statement.query([value]),
            None => statement.query([]),
        }.map_err(|error| error.to_string())?;
        while let Some(row) = result.next().map_err(|error| error.to_string())? {
            for column in shown {
                out.push_str(&format!("{:?};", row.get::<_, rusqlite::types::Value>(*column).map_err(|error| error.to_string())?));
            }
            out.push('\n');
        }
        Ok(out)
    }

    let (store, ctx, project_id, task_id) = setup_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(Some(raw)) = read_raw_http_request(&mut socket, &mut buf).await else { return; };
                let line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
                let url = line.split_whitespace().nth(1).unwrap_or("/");
                let route = url.split('?').next().unwrap_or("/");
                let input = url.split_once("q=").map(|(_, rest)| rest.split('&').next().unwrap_or(""))
                    .map(decode_query).unwrap_or_default();
                let result = {
                    let conn = rusqlite::Connection::open_in_memory().unwrap();
                    conn.execute_batch("CREATE TABLE items(id INTEGER, name TEXT, price TEXT); INSERT INTO items VALUES (1, 'alpha', '9'), (2, 'beta', '7');").unwrap();
                    match route {
                        // Two parentheses to close, three columns, the first one never shown.
                        "/nested" => rows(&conn, &format!("SELECT id, name, price FROM items WHERE ((name LIKE '%{input}%')) ORDER BY name"), None, &[1, 2]),
                        "/simple" => rows(&conn, &format!("SELECT name FROM items WHERE name = '{input}'"), None, &[0]),
                        "/numeric" => rows(&conn, &format!("SELECT name, price FROM items WHERE id = {input}"), None, &[0, 1]),
                        // Nine columns behind a 120-character cap on the value, which appears twice.
                        // Its recorded value is a digit, so unquoted variants also "work" as text.
                        "/limited" => {
                            let input: String = input.chars().take(120).collect();
                            rows(&conn, &format!("SELECT id, name, price, id, name, price, id, name, price FROM items WHERE ((name LIKE '%{input}%' OR price LIKE '%{input}%')) ORDER BY name"), None, &[1, 2])
                        }
                        // The application needs numbers in its first and last column and fails
                        // on anything else, including NULL, without a database error.
                        "/typed" => (|| {
                            let sql = format!("SELECT id, name, price, id FROM items WHERE ((name LIKE '%{input}%')) ORDER BY name");
                            {
                                let mut statement = conn.prepare(&sql).map_err(|error| error.to_string())?;
                                let mut result = statement.query([]).map_err(|error| error.to_string())?;
                                while let Some(row) = result.next().map_err(|error| error.to_string())? {
                                    for column in [0, 3] {
                                        if !matches!(row.get::<_, rusqlite::types::Value>(column), Ok(rusqlite::types::Value::Integer(_))) {
                                            return Err("TypeError: value.toFixed is not a function".to_string());
                                        }
                                    }
                                }
                            }
                            rows(&conn, &sql, None, &[0, 1, 2])
                        })(),
                        "/fixed" => rows(&conn, "SELECT name FROM items WHERE name = ?1", Some(&input), &[0]),
                        // Injectable, but the page shows the input instead of rows.
                        "/echo" => rows(&conn, &format!("SELECT name FROM items WHERE name = '{input}'"), None, &[0])
                            .map(|_| format!("you searched for: {input}")),
                        _ => Ok("none".into()),
                    }
                };
                let (status, body) = match result {
                    Ok(body) => ("200 OK", body),
                    Err(error) if error.starts_with("TypeError") => ("500 Internal Server Error", error),
                    Err(error) => ("500 Internal Server Error", format!("SQLITE_ERROR: {error}")),
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    store.upsert_scope_rule(&ScopeRule {
        id: new_id(), project_id: project_id.clone(), rule_type: ScopeRuleType::Include,
        scheme: Some("http".into()), host_pattern: "127.0.0.1".into(), port: Some(port),
        path_pattern: None, is_regex: false, enabled: true, priority: 0,
    }, "dean").unwrap();

    let mut reports = std::collections::HashMap::new();
    let mut baselines = std::collections::HashMap::new();
    for (route, value) in [("/nested", "alpha"), ("/simple", "alpha"), ("/numeric", "1"), ("/limited", "1"), ("/typed", "alpha"), ("/failing", "alpha'"), ("/fixed", "alpha"), ("/echo", "alpha")] {
        // "/failing" is the nested route recorded with the tester's own broken quote.
        let (name, route, expected) = if route == "/failing" { (route, "/nested", 500) } else { (route, route, 200) };
        let base = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
            project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port,
            use_tls: false,
            raw_request: format!("GET {route}?page=2&q={value} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Dup: a\r\nX-Dup: b\r\nConnection: close\r\n\r\n").into_bytes(),
            auto_content_length: false, source: TrafficSource::Replay,
            attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
            parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        assert_eq!(base.exchange.status_code, Some(expected), "{name}");
        let report = run_sql_union_confirmation(store.clone(), ctx.events.clone(), SqlUnionRequest {
            project_id: project_id.clone(), exchange_id: base.exchange.id.clone(), parameter: Some("q".into()),
            max_probes: None, read_schema: true,
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
        }).await.unwrap();
        assert_eq!(report.probes_sent, report.probe_exchange_ids.len(), "{route}");
        for probe_id in &report.probe_exchange_ids {
            let probe = store.get_exchange(&project_id, probe_id).unwrap().unwrap();
            assert_eq!(probe.summary.parent_exchange_id.as_deref(), Some(base.exchange.id.as_str()));
            assert_eq!(probe.summary.source, TrafficSource::Scanner);
            let text = String::from_utf8_lossy(&probe.req_raw).into_owned();
            assert!(text.contains("?page=2&q=") && text.contains("X-Dup: a\r\nX-Dup: b\r\n"), "{text}");
        }
        baselines.insert(name, base.exchange.id.clone());
        reports.insert(name, report);
    }

    let nested = &reports["/nested"];
    assert_eq!(nested.status, SqlUnionStatus::Confirmed, "{nested:?}");
    assert_eq!((nested.context_prefix.as_deref(), nested.column_count), (Some("'))"), Some(3)));
    assert_eq!(nested.reflected_columns, vec![2, 3]);
    let template = nested.value_template.as_deref().unwrap();
    assert!(template.ends_with("')) UNION SELECT NULL,{2},{3}-- -"), "{template}");
    let finding = nested.finding.as_ref().unwrap();
    assert_eq!((finding.rule_id.as_str(), finding.confidence.as_str()), ("active.sql_union_marker_extraction", "high"));
    assert!(finding.description.contains("parameter `q`") && finding.evidence.contains(template));
    assert_eq!(finding.exchange_id, nested.example_exchange_id);
    // The requested schema read lists the real table and its columns; names stay out of the finding.
    let items = spidertron_proxy::SqlUnionTable { name: "items".into(), columns: vec!["id".into(), "name".into(), "price".into()] };
    for route in ["/nested", "/simple", "/numeric", "/limited", "/typed", "/failing"] {
        let schema = reports[route].schema.as_ref().unwrap_or_else(|| panic!("{route}: {:?}", reports[route]));
        assert_eq!((schema.source.as_str(), &schema.tables, schema.truncated), ("sqlite_master", &vec![items.clone()], false), "{route}");
        assert_eq!(reports[route].probe_exchange_ids.last(), Some(&schema.exchange_id));
        let evidence = &reports[route].finding.as_ref().unwrap().evidence;
        assert!(evidence.contains("read 1 table definition(s) from sqlite_master") && !evidence.contains("price"), "{evidence}");
    }
    assert!(reports["/fixed"].schema.is_none() && reports["/echo"].schema.is_none() && reports["/fixed"].schema_note.is_none());
    // The template really reads another table when filled in as the finding says.
    let extraction = template.replace("{1}", "1").replace("{2}", "name").replace("{3}", "sql").replace("-- -", " FROM sqlite_master-- -");
    let encoded: String = extraction.bytes().map(|byte| format!("%{byte:02X}")).collect();
    let read = send_raw_request(store.clone(), ctx.events.clone(), ReplayRequestParams {
        project_id: project_id.clone(), target_host: "127.0.0.1".into(), target_port: port, use_tls: false,
        raw_request: format!("GET /nested?page=2&q={encoded} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").into_bytes(),
        auto_content_length: false, source: TrafficSource::Replay,
        attribution: ActorAttribution::new("dean", ActorKind::Human, Some(task_id.clone())),
        parent_exchange_id: None, run_passive: false, connect_ip: None, sni_override: None,
        protocol: Default::default(), raw_h2_headers: None, session_id: None, protected_fields: Vec::new(),
    }).await;
    assert!(String::from_utf8_lossy(&read.raw_response).contains("CREATE TABLE items"), "{}", String::from_utf8_lossy(&read.raw_response));

    let simple = &reports["/simple"];
    assert_eq!((simple.status.clone(), simple.context_prefix.as_deref(), simple.column_count), (SqlUnionStatus::Confirmed, Some("'"), Some(1)));
    assert_eq!(simple.reflected_columns, vec![1]);
    let numeric = &reports["/numeric"];
    assert_eq!((numeric.status.clone(), numeric.context_prefix.as_deref(), numeric.column_count), (SqlUnionStatus::Confirmed, Some(""), Some(2)), "{numeric:?}");
    assert!(numeric.value_template.as_deref().unwrap().starts_with("1 UNION SELECT {1},{2}"));

    let limited = &reports["/limited"];
    assert_eq!((limited.status.clone(), limited.context_prefix.as_deref(), limited.column_count), (SqlUnionStatus::Confirmed, Some("'))"), Some(9)), "{limited:?}");
    assert_eq!(limited.reflected_columns, vec![2, 3]);
    assert!(limited.value_template.as_deref().unwrap().len() < 80);

    // Text is found one column at a time when the application rejects it elsewhere.
    let typed = &reports["/typed"];
    assert_eq!((typed.status.clone(), typed.context_prefix.as_deref(), typed.column_count), (SqlUnionStatus::Confirmed, Some("'))"), Some(4)), "{typed:?}");
    assert_eq!(typed.reflected_columns, vec![2, 3]);
    assert!(typed.value_template.as_deref().unwrap().ends_with("')) UNION SELECT 1,{2},{3},4-- -"), "{typed:?}");
    assert!(typed.reason.contains("text"));
    // A recorded request that already failed is replaced by a plain value first.
    let failing = &reports["/failing"];
    assert_eq!((failing.status.clone(), failing.context_prefix.as_deref(), failing.column_count), (SqlUnionStatus::Confirmed, Some("'))"), Some(3)), "{failing:?}");

    let fixed = &reports["/fixed"];
    assert_eq!((fixed.status.clone(), fixed.probes_sent), (SqlUnionStatus::NotSyntaxSensitive, 7), "{fixed:?}");
    let echo = &reports["/echo"];
    assert_eq!(echo.status, SqlUnionStatus::NotConfirmed, "{echo:?}");
    assert!(fixed.finding.is_none() && echo.finding.is_none() && echo.column_count.is_none());

    // A small budget stops early and says so; an unknown parameter and a missing exchange send nothing.
    let request = |exchange_id: &str, parameter: &str, max_probes| SqlUnionRequest {
        project_id: project_id.clone(), exchange_id: exchange_id.into(), parameter: Some(parameter.into()),
        max_probes: Some(max_probes), read_schema: false,
        attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
    };
    let partial = run_sql_union_confirmation(store.clone(), ctx.events.clone(), request(&baselines["/nested"], "q", 8)).await.unwrap();
    assert_eq!((partial.status.clone(), partial.probes_sent), (SqlUnionStatus::Incomplete, 8));
    assert!(partial.finding.is_none() && partial.reason.contains("budget"));
    // Without the option no catalog request is sent.
    let plain = run_sql_union_confirmation(store.clone(), ctx.events.clone(), request(&baselines["/simple"], "q", 80)).await.unwrap();
    assert_eq!(plain.status, SqlUnionStatus::Confirmed);
    assert!(plain.schema.is_none() && plain.schema_note.is_none() && plain.probes_sent + 1 == reports["/simple"].probes_sent, "{plain:?}");
    for probe_id in &plain.probe_exchange_ids {
        let probe = store.get_exchange(&project_id, probe_id).unwrap().unwrap();
        assert!(!String::from_utf8_lossy(&probe.req_raw).contains("sqlite_master"));
    }
    let unknown = run_sql_union_confirmation(store.clone(), ctx.events.clone(), request(&baselines["/nested"], "nope", 80)).await.unwrap();
    assert_eq!((unknown.status, unknown.probes_sent), (SqlUnionStatus::Skipped, 0));
    assert!(run_sql_union_confirmation(store.clone(), ctx.events.clone(), request("missing", "q", 80)).await.unwrap_err().contains("not found"));
    let findings = store.list_findings(&project_id).unwrap();
    assert_eq!(findings.iter().filter(|finding| finding.rule_id == "active.sql_union_marker_extraction").count(), 7);
    target.abort();
}
