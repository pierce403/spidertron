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
