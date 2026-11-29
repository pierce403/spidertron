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
    run_active_scan, send_raw_request, ActiveScanRequest, AutomateRunner, CertificateAuthority,
    InterceptController, NodeEvent, ProxyContext, ProxyServer, ReplayRequestParams,
    StartFuzzRequest, WsActiveRegistry,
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
                        format!("<html><body>Result: {first} api_key=TESTSECRETKEY1234567890</body></html>")
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=abc123\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
                let body = format!("TLS-OK:{}", req.len());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
    });
    (store, ctx, proj.id, task.id)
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
        assert_eq!(list[0].task_id.as_deref(), Some(task_id.as_str()));
    }

    // 2. HTTPS CONNECT MITM verified against Spidertron's exported Root CA
    {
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
            format!("GET /secure HTTP/1.1\r\nHost: 127.0.0.1:{https_port}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();
        let mut tbuf = Vec::new();
        let resp = read_raw_http_response(&mut tls, &mut tbuf, "GET").await.unwrap();
        assert!(String::from_utf8_lossy(&resp).contains("TLS-OK:"));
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
        },
    )
    .await;
    assert_eq!(replay_out.exchange.status_code, Some(200));

    // Wait briefly for async passive checks on /vuln?q=hello
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let passive_findings = store.list_findings(&project_id).unwrap();
    assert!(passive_findings.iter().any(|f| f.rule_id == "passive.missing_csp"));
    assert!(passive_findings.iter().any(|f| f.rule_id == "passive.insecure_cookie"));
    assert!(passive_findings.iter().any(|f| f.rule_id == "passive.leaked_secret_token"));

    // 6. Active Scanner: refuses out-of-scope first, succeeds after adding explicit include scope
    let refused = run_active_scan(
        store.clone(),
        ctx.events.clone(),
        ActiveScanRequest {
            project_id: project_id.clone(),
            exchange_id: replay_out.exchange.id.clone(),
            attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task_id.clone())),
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
        },
    )
    .await;
    assert_eq!(store_fail.exchange.attempt_state, "failed");
    assert_eq!(store_fail.exchange.failure_stage, "storage");
    assert!(store_fail.error_text.contains("storage persist failed"));

    raw_srv.abort();
    proxy.shutdown();
}
