use crate::ca::{build_upstream_tls_config, CertificateAuthority};
use crate::events::NodeEvent;
use crate::intercept::{InterceptController, InterceptDecision, InterceptKind};
use crate::scanner::run_passive_checks;
use crate::wire::{read_raw_http_request, read_raw_http_response};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, ActorKind, TrafficSource};
use spidertron_core::http::{
    header_value, is_websocket_upgrade, parse_raw_request, parse_raw_response,
    rewrite_proxy_request_for_origin, split_host_port,
};
use spidertron_core::rewrite::{apply_rewrite_rules, RewriteDirection};
use spidertron_core::scope::is_in_scope;
use spidertron_core::ws::{WsDirection, WsError, WsFrame};
use spidertron_store::{NewExchange, ProjectStore, WsFrameRecord};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, error, info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub listen_addr: String,
    pub upstream_proxy: Option<String>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8080".into(),
            upstream_proxy: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct InjectedWsFrame {
    pub direction: WsDirection,
    pub opcode: u8,
    pub payload: Vec<u8>,
    pub attribution: ActorAttribution,
}

/// Registry of active WebSocket tunnels so the UI/API/CLI can inject/replay frames live.
#[derive(Default)]
pub struct WsActiveRegistry {
    channels: Mutex<HashMap<String, mpsc::UnboundedSender<InjectedWsFrame>>>,
}

impl WsActiveRegistry {
    pub fn register(&self, exchange_id: String, tx: mpsc::UnboundedSender<InjectedWsFrame>) {
        if let Ok(mut g) = self.channels.lock() {
            g.insert(exchange_id, tx);
        }
    }

    pub fn unregister(&self, exchange_id: &str) {
        if let Ok(mut g) = self.channels.lock() {
            g.remove(exchange_id);
        }
    }

    pub fn inject(&self, exchange_id: &str, frame: InjectedWsFrame) -> Result<(), String> {
        let guard = self.channels.lock().unwrap();
        let tx = guard
            .get(exchange_id)
            .ok_or_else(|| format!("no active WebSocket connection for exchange {exchange_id}"))?;
        tx.send(frame)
            .map_err(|_| "WebSocket connection closed".to_string())
    }
}

pub struct ProxyContext {
    pub store: Arc<dyn ProjectStore>,
    pub ca: Arc<CertificateAuthority>,
    pub intercept: Arc<InterceptController>,
    pub events: broadcast::Sender<NodeEvent>,
    pub ws_registry: Arc<WsActiveRegistry>,
    pub active_project_id: RwLock<String>,
    pub active_task_id: RwLock<Option<String>>,
    pub default_actor_name: RwLock<String>,
    pub upstream_proxy: RwLock<Option<String>>,
}

impl ProxyContext {
    pub fn current_project_id(&self) -> String {
        self.active_project_id.read().unwrap().clone()
    }

    pub fn set_active_project(&self, project_id: String) {
        *self.active_project_id.write().unwrap() = project_id;
    }

    pub fn current_task_id(&self) -> Option<String> {
        self.active_task_id.read().unwrap().clone()
    }

    pub fn set_active_task(&self, task_id: Option<String>) {
        *self.active_task_id.write().unwrap() = task_id;
    }

    pub fn current_default_actor(&self) -> String {
        self.default_actor_name.read().unwrap().clone()
    }

    pub fn set_default_actor(&self, actor: String) {
        if !actor.trim().is_empty() {
            *self.default_actor_name.write().unwrap() = actor.trim().to_string();
        }
    }

    pub fn current_upstream_proxy(&self) -> Option<String> {
        self.upstream_proxy.read().unwrap().clone()
    }

    pub fn set_upstream_proxy(&self, upstream: Option<String>) {
        *self.upstream_proxy.write().unwrap() = upstream;
    }
}

pub struct ProxyServer {
    local_addr: SocketAddr,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl ProxyServer {
    pub async fn start(listen_addr: &str, ctx: Arc<ProxyContext>) -> std::io::Result<Self> {
        let listener = TcpListener::bind(listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        info!("Spidertron MITM proxy listening on {local_addr}");

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        info!("Spidertron MITM proxy shutting down");
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let ctx_c = Arc::clone(&ctx);
                                tokio::spawn(async move {
                                    if let Err(err) = handle_client_connection(stream, ctx_c).await {
                                        debug!("proxy client {peer} closed: {err}");
                                    }
                                });
                            }
                            Err(err) => {
                                error!("proxy accept error: {err}");
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Parse optional `Proxy-Authorization: Basic base64(actor:task_id)` attribution so autonomous
/// agents routing through Spidertron get automatic named attribution and task linkage.
fn extract_proxy_attribution(
    headers: &[spidertron_core::http::RawHeader],
    ctx: &ProxyContext,
) -> ActorAttribution {
    if let Some(auth) = header_value(headers, "proxy-authorization") {
        if let Some(b64) = auth
            .strip_prefix("Basic ")
            .or_else(|| auth.strip_prefix("basic "))
        {
            if let Ok(decoded) = STANDARD.decode(b64.trim()) {
                let text = String::from_utf8_lossy(&decoded);
                if let Some((user, pass)) = text.split_once(':') {
                    let user = user.trim();
                    let pass = pass.trim();
                    if !user.is_empty() {
                        let task = if pass.is_empty() {
                            ctx.current_task_id()
                        } else {
                            Some(pass.to_string())
                        };
                        return ActorAttribution::new(user, ActorKind::Agent, task);
                    }
                }
            }
        }
    }
    ActorAttribution::new(
        ctx.current_default_actor(),
        ActorKind::Browser,
        ctx.current_task_id(),
    )
}

async fn handle_client_connection(mut client: TcpStream, ctx: Arc<ProxyContext>) -> Result<(), String> {
    let mut client_buf = Vec::new();
    let Some(first_req) = read_raw_http_request(&mut client, &mut client_buf)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(());
    };

    let parsed = parse_raw_request(&first_req).map_err(|e| e.to_string())?;
    let conn_attr = extract_proxy_attribution(&parsed.headers, &ctx);

    if parsed.method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(&parsed.target, 443);
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        client.flush().await.map_err(|e| e.to_string())?;

        // Perform TLS MITM handshake with dynamically signed leaf cert for `host`
        let server_cfg = ctx
            .ca
            .server_config_for_host(&host)
            .map_err(|e| e.to_string())?;
        let acceptor = TlsAcceptor::from(server_cfg);
        let tls_client = acceptor
            .accept(client)
            .await
            .map_err(|e| format!("MITM client TLS handshake for {host} failed: {e}"))?;

        serve_http_session(tls_client, "https", &host, port, true, conn_attr, ctx).await
    } else {
        // Explicit plain HTTP proxy request(s)
        let upgraded = process_single_plain_exchange(
            &mut client,
            &mut client_buf,
            first_req,
            conn_attr.clone(),
            Arc::clone(&ctx),
        )
        .await?;
        if upgraded {
            return Ok(());
        }

        // Handle additional keep-alive requests on the same proxy TCP socket
        loop {
            let next = match read_raw_http_request(&mut client, &mut client_buf).await {
                Ok(Some(raw)) => raw,
                Ok(None) => break,
                Err(_) => break,
            };
            let parsed_next = match parse_raw_request(&next) {
                Ok(p) => p,
                Err(_) => break,
            };
            let attr = extract_proxy_attribution(&parsed_next.headers, &ctx);
            match process_single_plain_exchange(&mut client, &mut client_buf, next, attr, Arc::clone(&ctx)).await {
                Ok(true) | Err(_) => break,
                Ok(false) => {}
            }
        }
        Ok(())
    }
}

async fn process_single_plain_exchange(
    client: &mut TcpStream,
    client_buf: &mut Vec<u8>,
    raw_req: Vec<u8>,
    attribution: ActorAttribution,
    ctx: Arc<ProxyContext>,
) -> Result<bool, String> {
    let parsed = parse_raw_request(&raw_req).map_err(|e| e.to_string())?;
    let (host, port) = extract_plain_target(&parsed);
    let origin_req = rewrite_proxy_request_for_origin(&raw_req);

    execute_mitm_exchange_on_stream(
        client,
        client_buf,
        "http",
        &host,
        port,
        false,
        origin_req,
        attribution,
        ctx,
    )
    .await
}

fn extract_plain_target(parsed: &spidertron_core::http::ParsedHttpRequest) -> (String, u16) {
    if let Some(rest) = parsed
        .target
        .strip_prefix("http://")
        .or_else(|| parsed.target.strip_prefix("https://"))
    {
        let authority = rest.split('/').next().unwrap_or("");
        let default_port = if parsed.target.starts_with("https://") {
            443
        } else {
            80
        };
        return split_host_port(authority, default_port);
    }
    let host_hdr = header_value(&parsed.headers, "host").unwrap_or("127.0.0.1");
    split_host_port(host_hdr, 80)
}

async fn serve_http_session<S>(
    mut client: S,
    scheme: &str,
    host: &str,
    port: u16,
    use_tls: bool,
    attribution: ActorAttribution,
    ctx: Arc<ProxyContext>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut client_buf = Vec::new();
    loop {
        let Some(raw_req) = read_raw_http_request(&mut client, &mut client_buf)
            .await
            .map_err(|e| e.to_string())?
        else {
            break;
        };

        let is_ws = execute_mitm_exchange_on_stream(
            &mut client,
            &mut client_buf,
            scheme,
            host,
            port,
            use_tls,
            raw_req,
            attribution.clone(),
            Arc::clone(&ctx),
        )
        .await?;

        if is_ws {
            // WebSocket tunnel owns the rest of this connection's lifetime
            break;
        }
    }
    Ok(())
}

/// Core MITM exchange pipeline:
/// 1. Scope & Match/Replace request rules
/// 2. Optional live Intercept on request
/// 3. Raw upstream TCP/TLS transmit (preserving wire bytes!)
/// 4. Match/Replace response rules & optional live Intercept on response
/// 5. Write exact bytes back to client
/// 6. Persist EVERY exchange outbound+inbound into ProjectStore + emit live WS event + passive scanner
/// 7. If `101 Switching Protocols` + WebSocket upgrade, pivot into logged/interceptable WebSocket frame proxy!
#[allow(clippy::too_many_arguments)]
async fn execute_mitm_exchange_on_stream<S>(
    client: &mut S,
    client_leftover: &mut Vec<u8>,
    scheme: &str,
    host: &str,
    port: u16,
    use_tls: bool,
    initial_req: Vec<u8>,
    attribution: ActorAttribution,
    ctx: Arc<ProxyContext>,
) -> Result<bool, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let project_id = ctx.current_project_id();
    let scope_rules = ctx.store.list_scope_rules(&project_id).unwrap_or_default();
    let rewrite_rules = ctx.store.list_rewrite_rules(&project_id).unwrap_or_default();

    let initial_parsed = parse_raw_request(&initial_req).ok();
    let initial_path = initial_parsed
        .as_ref()
        .map(|p| p.path.clone())
        .unwrap_or_else(|| "/".into());
    let initial_method = initial_parsed
        .as_ref()
        .map(|p| p.method.clone())
        .unwrap_or_else(|| "RAW".into());
    let in_scope = is_in_scope(&scope_rules, scheme, host, port, &initial_path, true);

    // 1. Request Match & Replace
    let (mut req_bytes, mut modified) =
        apply_rewrite_rules(&initial_req, &rewrite_rules, RewriteDirection::Request);
    let mut intercepted = false;

    // 2. Request Intercept
    if ctx
        .intercept
        .should_intercept(InterceptKind::HttpRequest, in_scope)
    {
        intercepted = true;
        match ctx
            .intercept
            .hold(
                &project_id,
                InterceptKind::HttpRequest,
                scheme,
                host,
                port,
                &initial_method,
                &initial_path,
                req_bytes.clone(),
                &attribution,
            )
            .await
        {
            InterceptDecision::Forward { raw, modified: m } => {
                req_bytes = raw;
                if m {
                    modified = true;
                }
            }
            InterceptDecision::Drop => {
                let drop_resp = b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 31\r\nConnection: close\r\n\r\nDropped by Spidertron Intercept".to_vec();
                let _ = client.write_all(&drop_resp).await;
                let _ = client.flush().await;
                record_exchange_and_scan(
                    &ctx,
                    &project_id,
                    scheme,
                    host,
                    port,
                    &req_bytes,
                    &drop_resp,
                    0,
                    &attribution,
                    in_scope,
                    true,
                    modified,
                    false,
                    "dropped by intercept".into(),
                );
                return Err("request dropped by intercept".into());
            }
        }
    }

    let final_req_parsed = parse_raw_request(&req_bytes).ok();
    let method = final_req_parsed
        .as_ref()
        .map(|p| p.method.clone())
        .unwrap_or(initial_method);
    let wants_ws = final_req_parsed
        .as_ref()
        .map(|p| is_websocket_upgrade(&p.headers))
        .unwrap_or(false);

    // 3. Connect upstream & forward exact wire bytes
    let start = Instant::now();
    let upstream_tcp = match connect_upstream(host, port, ctx.current_upstream_proxy().as_deref()).await {
        Ok(s) => s,
        Err(err) => {
            let err_resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                err.len()
            )
            .into_bytes();
            let _ = client.write_all(&err_resp).await;
            let _ = client.flush().await;
            record_exchange_and_scan(
                &ctx,
                &project_id,
                scheme,
                host,
                port,
                &req_bytes,
                &err_resp,
                start.elapsed().as_millis() as i64,
                &attribution,
                in_scope,
                intercepted,
                modified,
                false,
                err.clone(),
            );
            return Err(err);
        }
    };

    if use_tls {
        let tls_cfg = build_upstream_tls_config();
        let connector = TlsConnector::from(tls_cfg);
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| format!("invalid TLS server name: {host}"))?;
        let mut upstream = connector
            .connect(server_name, upstream_tcp)
            .await
            .map_err(|e| format!("upstream TLS connect failed: {e}"))?;

        finish_upstream_roundtrip(
            client,
            client_leftover,
            &mut upstream,
            scheme,
            host,
            port,
            &project_id,
            &req_bytes,
            &method,
            wants_ws,
            &rewrite_rules,
            in_scope,
            intercepted,
            modified,
            start,
            &attribution,
            &ctx,
        )
        .await
    } else {
        let mut upstream = upstream_tcp;
        finish_upstream_roundtrip(
            client,
            client_leftover,
            &mut upstream,
            scheme,
            host,
            port,
            &project_id,
            &req_bytes,
            &method,
            wants_ws,
            &rewrite_rules,
            in_scope,
            intercepted,
            modified,
            start,
            &attribution,
            &ctx,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_upstream_roundtrip<C, U>(
    client: &mut C,
    client_leftover: &mut Vec<u8>,
    upstream: &mut U,
    scheme: &str,
    host: &str,
    port: u16,
    project_id: &str,
    req_bytes: &[u8],
    method: &str,
    wants_ws: bool,
    rewrite_rules: &[spidertron_core::rewrite::RewriteRule],
    in_scope: bool,
    mut intercepted: bool,
    mut modified: bool,
    start: Instant,
    attribution: &ActorAttribution,
    ctx: &Arc<ProxyContext>,
) -> Result<bool, String>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    upstream
        .write_all(req_bytes)
        .await
        .map_err(|e| format!("upstream write error: {e}"))?;
    upstream
        .flush()
        .await
        .map_err(|e| format!("upstream flush error: {e}"))?;

    let mut upstream_leftover = Vec::new();
    let raw_resp = read_raw_http_response(upstream, &mut upstream_leftover, method)
        .await
        .map_err(|e| format!("upstream read error: {e}"))?;
    let duration_ms = start.elapsed().as_millis() as i64;

    // 4. Response Match & Replace
    let (mut resp_bytes, resp_rewritten) =
        apply_rewrite_rules(&raw_resp, rewrite_rules, RewriteDirection::Response);
    if resp_rewritten {
        modified = true;
    }

    // Optional Response Intercept
    if ctx
        .intercept
        .should_intercept(InterceptKind::HttpResponse, in_scope)
    {
        intercepted = true;
        let path = parse_raw_request(req_bytes)
            .map(|p| p.path)
            .unwrap_or_else(|_| "/".into());
        match ctx
            .intercept
            .hold(
                project_id,
                InterceptKind::HttpResponse,
                scheme,
                host,
                port,
                method,
                &path,
                resp_bytes.clone(),
                attribution,
            )
            .await
        {
            InterceptDecision::Forward { raw, modified: m } => {
                resp_bytes = raw;
                if m {
                    modified = true;
                }
            }
            InterceptDecision::Drop => {
                resp_bytes = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 32\r\nConnection: close\r\n\r\nResponse dropped by Spidertron!!".to_vec();
            }
        }
    }

    let is_ws_101 = wants_ws
        && parse_raw_response(&resp_bytes)
            .map(|r| r.status_code == 101)
            .unwrap_or(false);

    // 5. Deliver exact response bytes to client
    client
        .write_all(&resp_bytes)
        .await
        .map_err(|e| format!("client write error: {e}"))?;
    client
        .flush()
        .await
        .map_err(|e| format!("client flush error: {e}"))?;

    // 6. Log EVERY outbound + inbound exchange
    let exchange_id = record_exchange_and_scan(
        ctx,
        project_id,
        scheme,
        host,
        port,
        req_bytes,
        &resp_bytes,
        duration_ms,
        attribution,
        in_scope,
        intercepted,
        modified,
        is_ws_101,
        String::new(),
    );

    // 7. WebSocket 101 tunnel with full RFC 6455 frame logging, interception, and live injection
    if is_ws_101 {
        proxy_websocket_tunnel(
            client,
            client_leftover,
            upstream,
            &mut upstream_leftover,
            project_id,
            &exchange_id,
            scheme,
            host,
            port,
            in_scope,
            attribution,
            ctx,
        )
        .await?;
        return Ok(true);
    }

    Ok(should_close_connection(req_bytes, &resp_bytes))
}

fn should_close_connection(req_bytes: &[u8], resp_bytes: &[u8]) -> bool {
    if let Ok(req) = parse_raw_request(req_bytes) {
        let conn = header_value(&req.headers, "connection")
            .unwrap_or("")
            .to_ascii_lowercase();
        if conn.contains("close") {
            return true;
        }
        if req.version.eq_ignore_ascii_case("HTTP/1.0") && !conn.contains("keep-alive") {
            return true;
        }
    }
    if let Ok(resp) = parse_raw_response(resp_bytes) {
        let conn = header_value(&resp.headers, "connection")
            .unwrap_or("")
            .to_ascii_lowercase();
        if conn.contains("close") {
            return true;
        }
        if resp.version.eq_ignore_ascii_case("HTTP/1.0") && !conn.contains("keep-alive") {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn record_exchange_and_scan(
    ctx: &Arc<ProxyContext>,
    project_id: &str,
    scheme: &str,
    host: &str,
    port: u16,
    req_bytes: &[u8],
    resp_bytes: &[u8],
    duration_ms: i64,
    attribution: &ActorAttribution,
    in_scope: bool,
    intercepted: bool,
    modified: bool,
    is_websocket: bool,
    error_text: String,
) -> String {
    let parsed_req = parse_raw_request(req_bytes).ok();
    let parsed_resp = parse_raw_response(resp_bytes).ok();

    let method = parsed_req
        .as_ref()
        .map(|p| p.method.clone())
        .unwrap_or_else(|| "RAW".into());
    let path = parsed_req
        .as_ref()
        .map(|p| p.path.clone())
        .unwrap_or_else(|| "/".into());
    let query = parsed_req
        .as_ref()
        .map(|p| p.query.clone())
        .unwrap_or_default();
    let http_version = parsed_req
        .as_ref()
        .map(|p| p.version.clone())
        .unwrap_or_else(|| "HTTP/1.1".into());
    let req_headers = parsed_req
        .as_ref()
        .map(|p| p.headers.clone())
        .unwrap_or_default();
    let resp_headers = parsed_resp
        .as_ref()
        .map(|p| p.headers.clone())
        .unwrap_or_default();
    let status_code = parsed_resp.as_ref().map(|p| p.status_code);
    let content_type = header_value(&resp_headers, "content-type")
        .unwrap_or("")
        .to_string();

    let exchange_id = new_id();
    let new_ex = NewExchange {
        id: exchange_id.clone(),
        project_id: project_id.to_string(),
        scheme: scheme.to_string(),
        host: host.to_string(),
        port,
        method,
        path,
        query,
        http_version,
        status_code,
        content_type,
        duration_ms,
        req_raw: req_bytes.to_vec(),
        resp_raw: resp_bytes.to_vec(),
        req_headers,
        resp_headers,
        source: if intercepted {
            TrafficSource::Intercept
        } else {
            TrafficSource::Proxy
        },
        attribution: attribution.clone(),
        parent_exchange_id: None,
        in_scope,
        intercepted,
        modified,
        is_websocket,
        tags: vec![],
        notes: String::new(),
        error_text,
        created_at_ms: now_ms(),
    };

    match ctx.store.insert_exchange(&new_ex) {
        Ok(summary) => {
            let _ = ctx.events.send(NodeEvent::ExchangeRecorded(summary));
            if !resp_bytes.is_empty() {
                let store_c = Arc::clone(&ctx.store);
                let events_c = ctx.events.clone();
                let pid = project_id.to_string();
                let eid = exchange_id.clone();
                let tid = attribution.task_id.clone();
                tokio::spawn(async move {
                    run_passive_checks(store_c, events_c, &pid, &eid, tid);
                });
            }
        }
        Err(err) => warn!("failed to record proxy exchange: {err}"),
    }

    exchange_id
}

#[allow(clippy::too_many_arguments)]
async fn proxy_websocket_tunnel<C, U>(
    client: &mut C,
    client_leftover: &mut Vec<u8>,
    upstream: &mut U,
    upstream_leftover: &mut Vec<u8>,
    project_id: &str,
    exchange_id: &str,
    scheme: &str,
    host: &str,
    port: u16,
    in_scope: bool,
    attribution: &ActorAttribution,
    ctx: &Arc<ProxyContext>,
) -> Result<(), String>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (inject_tx, mut inject_rx) = mpsc::unbounded_channel::<InjectedWsFrame>();
    ctx.ws_registry
        .register(exchange_id.to_string(), inject_tx);

    let frame_counter = AtomicI64::new(1);
    let mut c_tmp = [0u8; 8192];
    let mut u_tmp = [0u8; 8192];

    let result: Result<(), String> = loop {
        // Drain any already-buffered complete frames before polling sockets
        if process_ws_buffer(
            client_leftover,
            upstream,
            WsDirection::ClientToServer,
            project_id,
            exchange_id,
            scheme,
            host,
            port,
            in_scope,
            attribution,
            &frame_counter,
            ctx,
        )
        .await?
        {
            break Ok(());
        }
        if process_ws_buffer(
            upstream_leftover,
            client,
            WsDirection::ServerToClient,
            project_id,
            exchange_id,
            scheme,
            host,
            port,
            in_scope,
            attribution,
            &frame_counter,
            ctx,
        )
        .await?
        {
            break Ok(());
        }

        tokio::select! {
            n = client.read(&mut c_tmp) => {
                match n {
                    Ok(0) => break Ok(()),
                    Ok(n) => client_leftover.extend_from_slice(&c_tmp[..n]),
                    Err(e) => break Err(format!("ws client read: {e}")),
                }
            }
            n = upstream.read(&mut u_tmp) => {
                match n {
                    Ok(0) => break Ok(()),
                    Ok(n) => upstream_leftover.extend_from_slice(&u_tmp[..n]),
                    Err(e) => break Err(format!("ws upstream read: {e}")),
                }
            }
            Some(injected) = inject_rx.recv() => {
                let masked = injected.direction == WsDirection::ClientToServer;
                let frame = WsFrame {
                    fin: true,
                    rsv: 0,
                    opcode: injected.opcode,
                    masked,
                    masking_key: if masked { Some([0x53, 0x50, 0x44, 0x52]) } else { None },
                    payload: injected.payload.clone(),
                };
                let wire = frame.encode();
                let write_res = match injected.direction {
                    WsDirection::ClientToServer => upstream.write_all(&wire).await,
                    WsDirection::ServerToClient => client.write_all(&wire).await,
                };
                if let Err(e) = write_res {
                    break Err(format!("ws inject write failed: {e}"));
                }
                let idx = frame_counter.fetch_add(1, Ordering::SeqCst);
                let rec = WsFrameRecord {
                    id: new_id(),
                    project_id: project_id.to_string(),
                    exchange_id: exchange_id.to_string(),
                    frame_index: idx,
                    direction: injected.direction,
                    opcode: injected.opcode,
                    fin: true,
                    payload_base64: STANDARD.encode(&injected.payload),
                    payload_text: String::from_utf8_lossy(&injected.payload).to_string(),
                    payload_raw: injected.payload,
                    modified: true,
                    dropped: false,
                    actor_name: injected.attribution.actor_name,
                    actor_kind: injected.attribution.actor_kind,
                    task_id: injected.attribution.task_id,
                    created_at_ms: now_ms(),
                };
                if let Ok(saved) = ctx.store.insert_ws_frame(&rec) {
                    let _ = ctx.events.send(NodeEvent::WsFrameRecorded(saved));
                }
            }
        }
    };

    ctx.ws_registry.unregister(exchange_id);
    result
}

/// Decode complete frames from `buf`, optionally intercept/modify/drop, log to `ws_frames`, and forward to `dest`.
/// Returns `Ok(true)` if a Close frame was forwarded.
#[allow(clippy::too_many_arguments)]
async fn process_ws_buffer<W: AsyncWrite + Unpin>(
    buf: &mut Vec<u8>,
    dest: &mut W,
    direction: WsDirection,
    project_id: &str,
    exchange_id: &str,
    scheme: &str,
    host: &str,
    port: u16,
    in_scope: bool,
    attribution: &ActorAttribution,
    counter: &AtomicI64,
    ctx: &Arc<ProxyContext>,
) -> Result<bool, String> {
    loop {
        match WsFrame::decode(buf) {
            Ok((mut frame, consumed)) => {
                buf.drain(..consumed);
                let is_close = frame.opcode == 0x8;
                let mut modified = false;
                let mut dropped = false;

                if matches!(frame.opcode, 0x1 | 0x2)
                    && ctx
                        .intercept
                        .should_intercept(InterceptKind::WsFrame, in_scope)
                {
                    match ctx
                        .intercept
                        .hold(
                            project_id,
                            InterceptKind::WsFrame,
                            scheme,
                            host,
                            port,
                            direction.as_str(),
                            "/ws",
                            frame.payload.clone(),
                            attribution,
                        )
                        .await
                    {
                        InterceptDecision::Forward { raw, modified: m } => {
                            frame.payload = raw;
                            modified = m;
                        }
                        InterceptDecision::Drop => {
                            dropped = true;
                        }
                    }
                }

                let idx = counter.fetch_add(1, Ordering::SeqCst);
                let rec = WsFrameRecord {
                    id: new_id(),
                    project_id: project_id.to_string(),
                    exchange_id: exchange_id.to_string(),
                    frame_index: idx,
                    direction,
                    opcode: frame.opcode,
                    fin: frame.fin,
                    payload_base64: STANDARD.encode(&frame.payload),
                    payload_text: frame.payload_text().unwrap_or_default(),
                    payload_raw: frame.payload.clone(),
                    modified,
                    dropped,
                    actor_name: attribution.actor_name.clone(),
                    actor_kind: attribution.actor_kind.clone(),
                    task_id: attribution.task_id.clone(),
                    created_at_ms: now_ms(),
                };
                if let Ok(saved) = ctx.store.insert_ws_frame(&rec) {
                    let _ = ctx.events.send(NodeEvent::WsFrameRecorded(saved));
                }

                if !dropped {
                    let wire = frame.encode();
                    dest.write_all(&wire)
                        .await
                        .map_err(|e| format!("ws forward write: {e}"))?;
                    dest.flush()
                        .await
                        .map_err(|e| format!("ws forward flush: {e}"))?;
                    if is_close {
                        return Ok(true);
                    }
                }
            }
            Err(WsError::Incomplete) => return Ok(false),
            Err(WsError::Invalid(e)) => return Err(e),
        }
    }
}

async fn connect_upstream(
    host: &str,
    port: u16,
    upstream_proxy: Option<&str>,
) -> Result<TcpStream, String> {
    if let Some(proxy_addr) = upstream_proxy.filter(|s| !s.trim().is_empty()) {
        let cleaned = proxy_addr
            .trim()
            .strip_prefix("http://")
            .or_else(|| proxy_addr.trim().strip_prefix("https://"))
            .unwrap_or(proxy_addr.trim());
        let mut s = TcpStream::connect(cleaned)
            .await
            .map_err(|e| format!("upstream proxy connect failed ({cleaned}): {e}"))?;
        let connect_req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        s.write_all(connect_req.as_bytes())
            .await
            .map_err(|e| format!("upstream proxy CONNECT write: {e}"))?;
        let mut buf = Vec::new();
        let resp = read_raw_http_response(&mut s, &mut buf, "CONNECT")
            .await
            .map_err(|e| format!("upstream proxy CONNECT read: {e}"))?;
        let parsed = parse_raw_response(&resp).map_err(|e| e.to_string())?;
        if parsed.status_code != 200 {
            return Err(format!(
                "upstream proxy rejected CONNECT with status {}",
                parsed.status_code
            ));
        }
        return Ok(s);
    }

    let addr = format!("{host}:{port}");
    TcpStream::connect(&addr)
        .await
        .map_err(|e| format!("upstream connect failed ({addr}): {e}"))
}
