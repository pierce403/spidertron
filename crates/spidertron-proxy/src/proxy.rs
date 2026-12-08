use crate::ca::CertificateAuthority;
use crate::events::NodeEvent;
use crate::h2_transport::{
    http1_raw_to_h2_spec, send_h2_over_stream, serve_h2_client_session, StreamRelayMsg,
};
use crate::intercept::{InterceptController, InterceptDecision, InterceptKind};
use crate::scanner::run_passive_checks;
use crate::transport::{
    connect_target, connect_target_tcp, load_project_routing_config, TargetEndpoint,
};
use crate::wire::{
    read_raw_http_request_detailed, read_raw_http_response_detailed, WireReadLimits,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{
    new_id, now_ms, ActorAttribution, ActorKind, AttributionBasis, TrafficSource, SCOPED_TOKEN_PREFIX,
};
use spidertron_core::http::{
    find_header_end, header_value, is_websocket_upgrade, parse_raw_request, parse_raw_response,
    rewrite_proxy_request_for_origin_with_trace, split_host_port,
};
use spidertron_core::rewrite::{apply_rewrite_rules_with_trace, RewriteDirection};
use spidertron_core::routing::ListenerSpec;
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
use tokio_rustls::TlsAcceptor;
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

/// The identity bound to a verified proxy credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyCredentialIdentity {
    pub actor_name: String,
    pub actor_kind: ActorKind,
}

/// Verifies a credential-shaped proxy password (`spdr_...`) for a project and returns the
/// identity bound to it, or `None` when it does not verify there. Installed by the node, which
/// owns the credential store; a context without one rejects every proxy credential.
pub type ProxyCredentialResolver =
    Arc<dyn Fn(&str, &str) -> Option<ProxyCredentialIdentity> + Send + Sync>;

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
    pub wire_limits: RwLock<WireReadLimits>,
    /// Verifies paired-agent credentials presented as the proxy password.
    pub credential_resolver: RwLock<Option<ProxyCredentialResolver>>,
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

    pub fn set_credential_resolver(&self, resolver: Option<ProxyCredentialResolver>) {
        *self.credential_resolver.write().unwrap() = resolver;
    }

    /// The identity bound to `secret` in `project_id`, when it verifies.
    pub fn verify_proxy_credential(&self, secret: &str, project_id: &str) -> Option<ProxyCredentialIdentity> {
        let resolver = self.credential_resolver.read().unwrap().clone()?;
        resolver(secret, project_id)
    }

    /// The legacy "default actor" setting. It is still accepted and reported by the Control
    /// API, but it no longer labels proxy traffic: traffic without a credential is recorded as
    /// `unattributed`, never under an operator-chosen name.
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

    pub fn current_wire_limits(&self) -> WireReadLimits {
        *self.wire_limits.read().unwrap()
    }

    pub fn set_wire_limits(&self, limits: WireReadLimits) {
        *self.wire_limits.write().unwrap() = limits;
    }
}

pub struct ProxyServer {
    local_addr: SocketAddr,
    spec: ListenerSpec,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl ProxyServer {
    pub async fn start(listen_addr: &str, ctx: Arc<ProxyContext>) -> std::io::Result<Self> {
        let spec = ListenerSpec {
            id: "primary".to_string(),
            name: "Primary Proxy".to_string(),
            listen_addr: listen_addr.to_string(),
            invisible_mode: false,
            redirect_host: None,
            redirect_port: None,
            redirect_tls: None,
        };
        Self::start_with_spec(spec, ctx).await
    }

    pub async fn start_with_spec(
        mut spec: ListenerSpec,
        ctx: Arc<ProxyContext>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(&spec.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        spec.listen_addr = local_addr.to_string();
        let spec_arc = Arc::new(spec.clone());
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        info!(
            "Spidertron MITM proxy listener '{}' ({}) listening on {local_addr}",
            spec.name, spec.id
        );

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        info!("Spidertron MITM proxy listener '{}' shutting down", spec_arc.id);
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let ctx_c = Arc::clone(&ctx);
                                let spec_c = Arc::clone(&spec_arc);
                                tokio::spawn(async move {
                                    if let Err(err) = handle_client_connection(stream, ctx_c, spec_c).await {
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
            spec,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn spec(&self) -> &ListenerSpec {
        &self.spec
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Proxy traffic whose sender presented no usable credential. It is never labelled as the
/// operator or as an agent, whatever the legacy default-actor setting says.
fn unattributed_proxy_attribution(ctx: &ProxyContext) -> ActorAttribution {
    ActorAttribution::proxy_default(ctx.current_task_id())
}

/// The `user` and `password` of a `Proxy-Authorization: Basic` header, trimmed.
fn proxy_basic_credentials(headers: &[spidertron_core::http::RawHeader]) -> Option<(String, String)> {
    let auth = header_value(headers, "proxy-authorization")?.trim();
    let (scheme, b64) = auth.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(b64.trim()).ok()?;
    let text = String::from_utf8_lossy(&decoded);
    let (user, pass) = text.split_once(':')?;
    Some((user.trim().to_string(), pass.trim().to_string()))
}

/// Attribution of a proxied request, with how it was established:
///
/// * `Basic <task>:<spdr_ token>` — a credential. When it is a paired agent's token granted
///   the active project, the request is that agent's (`proxy_credential`); the user part is
///   an optional task ID. Otherwise the request is `unattributed` (`rejected_credential`).
/// * `Basic <actor>:<task>` — an unverified claim (`proxy_claim`), kept for compatibility.
/// * nothing — `unattributed` (`unauthenticated`).
fn extract_proxy_attribution(
    headers: &[spidertron_core::http::RawHeader],
    ctx: &ProxyContext,
) -> ActorAttribution {
    let Some((user, pass)) = proxy_basic_credentials(headers) else {
        return unattributed_proxy_attribution(ctx);
    };
    if pass.starts_with(SCOPED_TOKEN_PREFIX) {
        return match ctx.verify_proxy_credential(&pass, &ctx.current_project_id()) {
            Some(identity) => {
                let task = if user.is_empty() || user == identity.actor_name {
                    ctx.current_task_id()
                } else {
                    Some(user)
                };
                ActorAttribution::new(identity.actor_name, identity.actor_kind, task)
                    .with_basis(AttributionBasis::ProxyCredential)
            }
            None => ActorAttribution::unattributed(ctx.current_task_id(), AttributionBasis::RejectedCredential),
        };
    }
    if user.is_empty() {
        return unattributed_proxy_attribution(ctx);
    }
    let task = if pass.is_empty() { ctx.current_task_id() } else { Some(pass) };
    ActorAttribution::new(user, ActorKind::Agent, task).with_basis(AttributionBasis::ProxyClaim)
}

/// Replaces the value of every `Proxy-Authorization` header that carries a Spidertron
/// credential (`spdr_...`) so the secret never reaches History, exports or the event feed.
/// Other bytes, including other proxy-auth headers, are kept as sent. Returns `None` when
/// nothing needed redacting.
pub fn redact_proxy_credentials(raw: &[u8]) -> Option<Vec<u8>> {
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
        .unwrap_or(raw.len());
    let head = &raw[..head_end];
    let mut out = Vec::with_capacity(raw.len());
    let mut changed = false;
    let mut start = 0;
    while start < head.len() {
        let end = head[start..].iter().position(|b| *b == b'\n').map(|p| start + p + 1).unwrap_or(head.len());
        let line = &head[start..end];
        let redact = line.iter().position(|b| *b == b':').filter(|colon| {
            line[..*colon].eq_ignore_ascii_case(b"proxy-authorization")
        }).and_then(|colon| {
            let value = String::from_utf8_lossy(&line[colon + 1..]);
            let (scheme, b64) = value.trim().split_once(' ')?;
            if !scheme.eq_ignore_ascii_case("basic") {
                return None;
            }
            let decoded = STANDARD.decode(b64.trim()).ok()?;
            let carries = String::from_utf8_lossy(&decoded)
                .split_once(':')
                .is_some_and(|(_, pass)| pass.trim().starts_with(SCOPED_TOKEN_PREFIX));
            carries.then_some(colon)
        });
        match redact {
            Some(colon) => {
                changed = true;
                out.extend_from_slice(&line[..=colon]);
                out.extend_from_slice(b" Basic [redacted spidertron credential]");
                let eol = if line.ends_with(b"\r\n") { &b"\r\n"[..] } else if line.ends_with(b"\n") { &b"\n"[..] } else { &b""[..] };
                out.extend_from_slice(eol);
            }
            None => out.extend_from_slice(line),
        }
        start = end;
    }
    if !changed {
        return None;
    }
    out.extend_from_slice(&raw[head_end..]);
    Some(out)
}

struct ExchangeCaptureMeta<'a> {
    exchange_id: String,
    project_id: &'a str,
    scheme: &'a str,
    host: &'a str,
    port: u16,
    req_bytes: &'a [u8],
    resp_bytes: &'a [u8],
    req_original_raw: Vec<u8>,
    resp_original_raw: Vec<u8>,
    interim_responses_raw: Vec<Vec<u8>>,
    duration_ms: i64,
    attribution: &'a ActorAttribution,
    in_scope: bool,
    intercepted: bool,
    modified: bool,
    is_websocket: bool,
    error_text: String,
    attempt_state: String,
    failure_stage: String,
    transforms: Vec<String>,
    truncated: bool,
}

async fn handle_client_connection(
    mut client: TcpStream,
    ctx: Arc<ProxyContext>,
    spec: Arc<ListenerSpec>,
) -> Result<(), String> {
    // Invisible TLS redirect mode for non-proxy-aware HTTPS clients connecting directly to listener.
    if spec.invisible_mode && spec.redirect_tls == Some(true) {
        let target_host = spec
            .redirect_host
            .clone()
            .ok_or_else(|| "invisible TLS listener requires redirect_host".to_string())?;
        let target_port = spec.redirect_port.unwrap_or(443);
        let conn_attr = unattributed_proxy_attribution(&ctx);
        let server_cfg = ctx
            .ca
            .server_config_for_host(&target_host)
            .map_err(|e| format!("invisible TLS leaf cert failed: {e}"))?;
        let tls_client = TlsAcceptor::from(server_cfg)
            .accept(client)
            .await
            .map_err(|e| format!("invisible TLS accept failed: {e}"))?;
        return serve_http_session(
            tls_client,
            "https",
            &target_host,
            target_port,
            true,
            conn_attr,
            ctx,
        )
        .await;
    }

    let mut client_buf = Vec::new();
    let limits = ctx.current_wire_limits();
    let first_read = match read_raw_http_request_detailed(&mut client, &mut client_buf, limits).await
    {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err(e) => {
            if !client_buf.is_empty() {
                let pid = ctx.current_project_id();
                let attr = unattributed_proxy_attribution(&ctx);
                record_exchange_and_scan(
                    &ctx,
                    ExchangeCaptureMeta {
                        exchange_id: new_id(),
                        project_id: &pid,
                        scheme: "http",
                        host: "client",
                        port: 0,
                        req_bytes: &client_buf,
                        resp_bytes: &[],
                        req_original_raw: Vec::new(),
                        resp_original_raw: Vec::new(),
                        interim_responses_raw: Vec::new(),
                        duration_ms: 0,
                        attribution: &attr,
                        in_scope: false,
                        intercepted: false,
                        modified: false,
                        is_websocket: false,
                        error_text: format!("client request read error: {e}"),
                        attempt_state: "failed".into(),
                        failure_stage: "client_read".into(),
                        transforms: Vec::new(),
                        truncated: false,
                    },
                );
            }
            return Err(e.to_string());
        }
    };

    if !first_read.completeness.is_complete() {
        let pid = ctx.current_project_id();
        let attr = unattributed_proxy_attribution(&ctx);
        let parsed_opt = parse_raw_request(&first_read.raw).ok();
        let (host, port) = parsed_opt
            .as_ref()
            .map(extract_plain_target)
            .unwrap_or_else(|| ("client".to_string(), 0));
        let err_desc = first_read.completeness.describe();
        let stage = first_read.completeness.failure_stage();
        record_exchange_and_scan(
            &ctx,
            ExchangeCaptureMeta {
                exchange_id: new_id(),
                project_id: &pid,
                scheme: "http",
                host: &host,
                port,
                req_bytes: &first_read.raw,
                resp_bytes: &[],
                req_original_raw: Vec::new(),
                resp_original_raw: Vec::new(),
                interim_responses_raw: Vec::new(),
                duration_ms: 0,
                attribution: &attr,
                in_scope: false,
                intercepted: false,
                modified: false,
                is_websocket: false,
                error_text: format!("client request {}: {err_desc}", stage),
                attempt_state: first_read.completeness.attempt_state().into(),
                failure_stage: if stage.is_empty() {
                    "client_read".into()
                } else {
                    format!("client_{stage}")
                },
                transforms: Vec::new(),
                truncated: first_read.completeness.is_truncated(),
            },
        );
        return Err(err_desc);
    }

    let first_req = first_read.raw;
    let parsed = match parse_raw_request(&first_req) {
        Ok(p) => p,
        Err(e) => {
            let pid = ctx.current_project_id();
            let attr = unattributed_proxy_attribution(&ctx);
            record_exchange_and_scan(
                &ctx,
                ExchangeCaptureMeta {
                    exchange_id: new_id(),
                    project_id: &pid,
                    scheme: "http",
                    host: "client",
                    port: 0,
                    req_bytes: &first_req,
                    resp_bytes: &[],
                    req_original_raw: Vec::new(),
                    resp_original_raw: Vec::new(),
                    interim_responses_raw: Vec::new(),
                    duration_ms: 0,
                    attribution: &attr,
                    in_scope: false,
                    intercepted: false,
                    modified: false,
                    is_websocket: false,
                    error_text: format!("malformed client request: {e}"),
                    attempt_state: "failed".into(),
                    failure_stage: "client_framing".into(),
                    transforms: Vec::new(),
                    truncated: false,
                },
            );
            return Err(e.to_string());
        }
    };
    let conn_attr = extract_proxy_attribution(&parsed.headers, &ctx);

    if parsed.method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(&parsed.target, 443);
        let connect_start = Instant::now();
        let pid = ctx.current_project_id();
        let routing_cfg = load_project_routing_config(ctx.store.as_ref(), &pid);

        // Selective TLS Pass-Through: opaque TCP tunnel with NO MITM decryption; explicitly logged
        // as `attempt_state = "passthrough"` so operators never mistake it for inspected HTTP.
        if routing_cfg.should_passthrough_tls(&host, port) {
            let endpoint = TargetEndpoint::new(&host, port, false);
            let scope_rules = ctx.store.list_scope_rules(&pid).unwrap_or_default();
            let in_scope = is_in_scope(&scope_rules, "https", &host, port, "/", true);
            match connect_target_tcp(
                &endpoint,
                &routing_cfg,
                ctx.current_upstream_proxy().as_deref(),
            )
            .await
            {
                Ok(mut upstream) => {
                    client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .map_err(|e| e.to_string())?;
                    client.flush().await.map_err(|e| e.to_string())?;
                    let copy_res =
                        tokio::io::copy_bidirectional(&mut client, &mut upstream.stream).await;
                    let (c2s, s2c, err_txt) = match copy_res {
                        Ok((a, b)) => (a, b, String::new()),
                        Err(e) => (0, 0, format!("passthrough tunnel closed: {e}")),
                    };
                    let mut tr = vec!["tls.passthrough_opaque".to_string()];
                    tr.extend(upstream.transforms);
                    let ex = NewExchange {
                        id: new_id(),
                        project_id: pid.clone(),
                        scheme: "https".to_string(),
                        host: host.clone(),
                        port,
                        method: "CONNECT".to_string(),
                        path: "/".to_string(),
                        query: String::new(),
                        http_version: parsed.version.clone(),
                        status_code: None,
                        content_type: "application/octet-stream".to_string(),
                        duration_ms: connect_start.elapsed().as_millis() as i64,
                        req_raw: Vec::new(),
                        resp_raw: Vec::new(),
                        req_original_raw: Vec::new(),
                        resp_original_raw: Vec::new(),
                        interim_responses_raw: Vec::new(),
                        req_headers: Vec::new(),
                        resp_headers: Vec::new(),
                        source: TrafficSource::Proxy,
                        attribution: conn_attr.clone(),
                        parent_exchange_id: None,
                        in_scope,
                        intercepted: false,
                        modified: false,
                        is_websocket: false,
                        tags: vec!["tls-passthrough".to_string(), "opaque".to_string()],
                        notes: format!(
                            "Opaque TLS pass-through (not decrypted; client->origin {c2s} B, origin->client {s2c} B)"
                        ),
                        error_text: err_txt,
                        attempt_state: "passthrough".to_string(),
                        failure_stage: String::new(),
                        transforms: tr,
                        truncated: false,
                        created_at_ms: now_ms(),
                    };
                    if let Ok(saved) = ctx.store.insert_exchange(&ex) {
                        let _ = ctx.events.send(NodeEvent::ExchangeRecorded(saved));
                    }
                    return Ok(());
                }
                Err(err) => {
                    let msg = err.message.clone();
                    let err_resp = format!(
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                        msg.len()
                    )
                    .into_bytes();
                    let _ = client.write_all(&err_resp).await;
                    let _ = client.flush().await;
                    record_exchange_and_scan(
                        &ctx,
                        ExchangeCaptureMeta {
                            exchange_id: new_id(),
                            project_id: &pid,
                            scheme: "https",
                            host: &host,
                            port,
                            req_bytes: &first_req,
                            resp_bytes: &err_resp,
                            req_original_raw: Vec::new(),
                            resp_original_raw: Vec::new(),
                            interim_responses_raw: Vec::new(),
                            duration_ms: connect_start.elapsed().as_millis() as i64,
                            attribution: &conn_attr,
                            in_scope,
                            intercepted: false,
                            modified: false,
                            is_websocket: false,
                            error_text: msg.clone(),
                            attempt_state: "failed".into(),
                            failure_stage: err.stage.into(),
                            transforms: vec!["tls.passthrough_opaque".to_string()],
                            truncated: false,
                        },
                    );
                    return Err(msg);
                }
            }
        }

        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        client.flush().await.map_err(|e| e.to_string())?;

        // Perform TLS MITM handshake with dynamically signed leaf cert for `host`
        // Advertising h2 alongside http/1.1 when enabled in project HTTP protocol policy.
        let client_alpn: &[&[u8]] = if routing_cfg.http_protocol.enable_h2_client {
            &[b"h2", b"http/1.1"]
        } else {
            &[b"http/1.1"]
        };
        let server_cfg = match ctx.ca.server_config_for_host_with_alpn(&host, client_alpn) {
            Ok(cfg) => cfg,
            Err(e) => {
                let pid = ctx.current_project_id();
                let scope_rules = ctx.store.list_scope_rules(&pid).unwrap_or_default();
                let in_scope = is_in_scope(&scope_rules, "https", &host, port, "/", true);
                let msg = format!("MITM leaf cert generation for {host} failed: {e}");
                record_exchange_and_scan(
                    &ctx,
                    ExchangeCaptureMeta {
                        exchange_id: new_id(),
                        project_id: &pid,
                        scheme: "https",
                        host: &host,
                        port,
                        req_bytes: &first_req,
                        resp_bytes: &[],
                        req_original_raw: Vec::new(),
                        resp_original_raw: Vec::new(),
                        interim_responses_raw: Vec::new(),
                        duration_ms: connect_start.elapsed().as_millis() as i64,
                        attribution: &conn_attr,
                        in_scope,
                        intercepted: false,
                        modified: false,
                        is_websocket: false,
                        error_text: msg.clone(),
                        attempt_state: "failed".into(),
                        failure_stage: "client_tls".into(),
                        transforms: Vec::new(),
                        truncated: false,
                    },
                );
                return Err(msg);
            }
        };
        let acceptor = TlsAcceptor::from(server_cfg);
        let tls_client = match acceptor.accept(client).await {
            Ok(s) => s,
            Err(e) => {
                let pid = ctx.current_project_id();
                let scope_rules = ctx.store.list_scope_rules(&pid).unwrap_or_default();
                let in_scope = is_in_scope(&scope_rules, "https", &host, port, "/", true);
                let msg = format!("MITM client TLS handshake for {host} failed: {e}");
                record_exchange_and_scan(
                    &ctx,
                    ExchangeCaptureMeta {
                        exchange_id: new_id(),
                        project_id: &pid,
                        scheme: "https",
                        host: &host,
                        port,
                        req_bytes: &first_req,
                        resp_bytes: &[],
                        req_original_raw: Vec::new(),
                        resp_original_raw: Vec::new(),
                        interim_responses_raw: Vec::new(),
                        duration_ms: connect_start.elapsed().as_millis() as i64,
                        attribution: &conn_attr,
                        in_scope,
                        intercepted: false,
                        modified: false,
                        is_websocket: false,
                        error_text: msg.clone(),
                        attempt_state: "failed".into(),
                        failure_stage: "client_tls".into(),
                        transforms: Vec::new(),
                        truncated: false,
                    },
                );
                return Err(msg);
            }
        };

        let negotiated_h2 = tls_client.get_ref().1.alpn_protocol() == Some(b"h2");
        if negotiated_h2 {
            serve_h2_client_session(tls_client, &host, port, conn_attr, ctx).await
        } else {
            serve_http_session(tls_client, "https", &host, port, true, conn_attr, ctx).await
        }
    } else {
        // Explicit plain HTTP proxy (or invisible/redirect listener) request(s)
        let upgraded = process_single_plain_exchange(
            &mut client,
            &mut client_buf,
            first_req,
            conn_attr.clone(),
            Arc::clone(&ctx),
            &spec,
        )
        .await?;
        if upgraded {
            return Ok(());
        }

        // Handle additional keep-alive requests on the same proxy TCP socket
        loop {
            let next_read = match read_raw_http_request_detailed(
                &mut client,
                &mut client_buf,
                ctx.current_wire_limits(),
            )
            .await
            {
                Ok(Some(r)) => r,
                Ok(None) => break,
                Err(_) => break,
            };
            if !next_read.completeness.is_complete() {
                let pid = ctx.current_project_id();
                let attr = unattributed_proxy_attribution(&ctx);
                let (host, port) = parse_raw_request(&next_read.raw)
                    .map(|p| extract_plain_target(&p))
                    .unwrap_or_else(|_| ("client".into(), 0));
                record_exchange_and_scan(
                    &ctx,
                    ExchangeCaptureMeta {
                        exchange_id: new_id(),
                        project_id: &pid,
                        scheme: "http",
                        host: &host,
                        port,
                        req_bytes: &next_read.raw,
                        resp_bytes: &[],
                        req_original_raw: Vec::new(),
                        resp_original_raw: Vec::new(),
                        interim_responses_raw: Vec::new(),
                        duration_ms: 0,
                        attribution: &attr,
                        in_scope: false,
                        intercepted: false,
                        modified: false,
                        is_websocket: false,
                        error_text: next_read.completeness.describe(),
                        attempt_state: next_read.completeness.attempt_state().into(),
                        failure_stage: format!("client_{}", next_read.completeness.failure_stage()),
                        transforms: Vec::new(),
                        truncated: next_read.completeness.is_truncated(),
                    },
                );
                break;
            }
            let next = next_read.raw;
            let parsed_next = match parse_raw_request(&next) {
                Ok(p) => p,
                Err(_) => break,
            };
            let attr = extract_proxy_attribution(&parsed_next.headers, &ctx);
            match process_single_plain_exchange(
                &mut client,
                &mut client_buf,
                next,
                attr,
                Arc::clone(&ctx),
                &spec,
            )
            .await
            {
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
    spec: &ListenerSpec,
) -> Result<bool, String> {
    let parsed = parse_raw_request(&raw_req).map_err(|e| e.to_string())?;
    let (mut host, mut port) = extract_plain_target(&parsed);
    let mut use_tls = false;
    // The client's own copy is stored as the original request. Keep a credential out of it.
    let (raw_req, redacted) = match redact_proxy_credentials(&raw_req) {
        Some(clean) => (clean, true),
        None => (raw_req, false),
    };
    let (origin_req, mut hop_transforms) = rewrite_proxy_request_for_origin_with_trace(&raw_req);
    if redacted {
        hop_transforms.push("proxy.redact_proxy_credential".to_string());
    }
    if let Some(ref rh) = spec.redirect_host {
        if !rh.trim().is_empty() {
            host = rh.trim().to_string();
            port = spec.redirect_port.unwrap_or(if spec.redirect_tls == Some(true) { 443 } else { 80 });
            use_tls = spec.redirect_tls.unwrap_or(false);
            hop_transforms.push(format!("listener.redirect:{host}:{port}"));
        }
    }
    let scheme = if use_tls { "https" } else { "http" };

    execute_mitm_exchange_on_stream(
        client,
        client_buf,
        scheme,
        &host,
        port,
        use_tls,
        raw_req,
        origin_req,
        hop_transforms,
        attribution,
        ctx,
    )
    .await
}

fn extract_plain_target(parsed: &spidertron_core::http::ParsedHttpRequest) -> (String, u16) {
    // `ws://` and `wss://` arrive here when a browser sends a WebSocket handshake
    // to the proxy in absolute form.
    for (prefix, default_port) in [("http://", 80), ("https://", 443), ("ws://", 80), ("wss://", 443)] {
        let head = parsed.target.get(..prefix.len()).unwrap_or("");
        if head.eq_ignore_ascii_case(prefix) {
            let rest = &parsed.target[prefix.len()..];
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            return split_host_port(authority, default_port);
        }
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
        let req_read = match read_raw_http_request_detailed(
            &mut client,
            &mut client_buf,
            ctx.current_wire_limits(),
        )
        .await
        {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(e) => {
                if !client_buf.is_empty() {
                    let pid = ctx.current_project_id();
                    let scope_rules = ctx.store.list_scope_rules(&pid).unwrap_or_default();
                    let in_scope = is_in_scope(&scope_rules, scheme, host, port, "/", true);
                    record_exchange_and_scan(
                        &ctx,
                        ExchangeCaptureMeta {
                            exchange_id: new_id(),
                            project_id: &pid,
                            scheme,
                            host,
                            port,
                            req_bytes: &client_buf,
                            resp_bytes: &[],
                            req_original_raw: Vec::new(),
                            resp_original_raw: Vec::new(),
                            interim_responses_raw: Vec::new(),
                            duration_ms: 0,
                            attribution: &attribution,
                            in_scope,
                            intercepted: false,
                            modified: false,
                            is_websocket: false,
                            error_text: format!("client read error: {e}"),
                            attempt_state: "failed".into(),
                            failure_stage: "client_read".into(),
                            transforms: Vec::new(),
                            truncated: false,
                        },
                    );
                }
                return Err(e.to_string());
            }
        };

        if !req_read.completeness.is_complete() {
            let pid = ctx.current_project_id();
            let scope_rules = ctx.store.list_scope_rules(&pid).unwrap_or_default();
            let in_scope = is_in_scope(&scope_rules, scheme, host, port, "/", true);
            record_exchange_and_scan(
                &ctx,
                ExchangeCaptureMeta {
                    exchange_id: new_id(),
                    project_id: &pid,
                    scheme,
                    host,
                    port,
                    req_bytes: &req_read.raw,
                    resp_bytes: &[],
                    req_original_raw: Vec::new(),
                    resp_original_raw: Vec::new(),
                    interim_responses_raw: Vec::new(),
                    duration_ms: 0,
                    attribution: &attribution,
                    in_scope,
                    intercepted: false,
                    modified: false,
                    is_websocket: false,
                    error_text: req_read.completeness.describe(),
                    attempt_state: req_read.completeness.attempt_state().into(),
                    failure_stage: format!("client_{}", req_read.completeness.failure_stage()),
                    transforms: Vec::new(),
                    truncated: req_read.completeness.is_truncated(),
                },
            );
            break;
        }

        let raw_req = req_read.raw;
        let is_ws = execute_mitm_exchange_on_stream(
            &mut client,
            &mut client_buf,
            scheme,
            host,
            port,
            use_tls,
            raw_req.clone(),
            raw_req,
            Vec::new(),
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
/// 1. Pre-assign attempt ID before network I/O; apply byte-safe Match/Replace request rules
/// 2. Optional live Intercept on request (retaining original vs edited bytes)
/// 3. Raw upstream TCP/TLS transmit (preserving wire bytes and recording EVERY failure stage)
/// 4. Interim 1xx forwarding, response Match/Replace, and optional live Intercept on response
/// 5. Write exact bytes back to client (still logging if client disconnects mid-write)
/// 6. Persist EVERY attempt into ProjectStore + emit live WS event + passive scanner
/// 7. If `101 Switching Protocols` + WebSocket upgrade, pivot into logged/interceptable WebSocket tunnel
#[allow(clippy::too_many_arguments)]
async fn execute_mitm_exchange_on_stream<S>(
    client: &mut S,
    client_leftover: &mut Vec<u8>,
    scheme: &str,
    host: &str,
    port: u16,
    use_tls: bool,
    original_client_req: Vec<u8>,
    initial_origin_req: Vec<u8>,
    mut transforms: Vec<String>,
    attribution: ActorAttribution,
    ctx: Arc<ProxyContext>,
) -> Result<bool, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let exchange_id = new_id();
    let project_id = ctx.current_project_id();
    let scope_rules = ctx.store.list_scope_rules(&project_id).unwrap_or_default();
    let rewrite_rules = ctx.store.list_rewrite_rules(&project_id).unwrap_or_default();

    let initial_parsed = parse_raw_request(&initial_origin_req).ok();
    let initial_path = initial_parsed
        .as_ref()
        .map(|p| p.path.clone())
        .unwrap_or_else(|| "/".into());
    let initial_query = initial_parsed
        .as_ref()
        .map(|p| p.query.clone())
        .unwrap_or_default();
    let initial_method = initial_parsed
        .as_ref()
        .map(|p| p.method.clone())
        .unwrap_or_else(|| "RAW".into());
    let in_scope = is_in_scope(&scope_rules, scheme, host, port, &initial_path, true);

    // 1. Byte-safe Request Match & Replace
    let (mut req_bytes, req_rewrites) =
        apply_rewrite_rules_with_trace(&initial_origin_req, &rewrite_rules, RewriteDirection::Request);
    let mut modified = !req_rewrites.is_empty();
    transforms.extend(req_rewrites);
    let mut intercepted = false;

    // 2. Request Intercept (honoring ordered PAR-04 HTTPQL intercept rules when configured)
    let capture_policy: spidertron_core::httpql::CapturePolicy = ctx
        .store
        .get_meta(&format!("capture_policy:{project_id}"))
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let mut do_intercept = ctx
        .intercept
        .should_intercept(InterceptKind::HttpRequest, in_scope);
    if do_intercept && !capture_policy.intercept_rules.is_empty() {
        let req_text_lossy = String::from_utf8_lossy(&req_bytes);
        let req_view = spidertron_core::httpql::HttpExchangeView {
            sequence_num: 0,
            scheme,
            host,
            port,
            method: &initial_method,
            path: &initial_path,
            query: &initial_query,
            protocol: "HTTP/1.1",
            status_code: None,
            content_type: "",
            req_len: req_bytes.len() as i64,
            resp_len: 0,
            duration_ms: 0,
            source: "proxy",
            actor_name: &attribution.actor_name,
            actor_kind: attribution.actor_kind.as_str(),
            actor_basis: attribution.basis.as_str(),
            task_id: attribution.task_id.as_deref(),
            tags: &[],
            note: "",
            in_scope,
            is_websocket: false,
            attempt_state: "completed",
            failure_stage: "",
            error_text: "",
            req_text: &req_text_lossy,
            resp_text: "",
            req_headers_text: &req_text_lossy,
            resp_headers_text: "",
        };
        if let Some(action) = capture_policy.evaluate_intercept_rules(&req_view) {
            do_intercept = action == spidertron_core::httpql::InterceptRuleAction::Intercept;
        }
    }
    if do_intercept {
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
                    transforms.push("intercept.request_edit".to_string());
                }
            }
            InterceptDecision::Drop => {
                let drop_resp = b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 31\r\nConnection: close\r\n\r\nDropped by Spidertron Intercept".to_vec();
                let _ = client.write_all(&drop_resp).await;
                let _ = client.flush().await;
                let req_orig = if original_client_req != req_bytes {
                    original_client_req
                } else {
                    Vec::new()
                };
                record_exchange_and_scan(
                    &ctx,
                    ExchangeCaptureMeta {
                        exchange_id,
                        project_id: &project_id,
                        scheme,
                        host,
                        port,
                        req_bytes: &req_bytes,
                        resp_bytes: &drop_resp,
                        req_original_raw: req_orig,
                        resp_original_raw: Vec::new(),
                        interim_responses_raw: Vec::new(),
                        duration_ms: 0,
                        attribution: &attribution,
                        in_scope,
                        intercepted: true,
                        modified,
                        is_websocket: false,
                        error_text: "dropped by intercept".into(),
                        attempt_state: "dropped".into(),
                        failure_stage: "intercept_drop".into(),
                        transforms,
                        truncated: false,
                    },
                );
                return Err("request dropped by intercept".into());
            }
        }
    }

    let req_original_raw = if original_client_req != req_bytes {
        original_client_req
    } else {
        Vec::new()
    };

    let final_req_parsed = parse_raw_request(&req_bytes).ok();
    let method = final_req_parsed
        .as_ref()
        .map(|p| p.method.clone())
        .unwrap_or(initial_method);
    let wants_ws = final_req_parsed
        .as_ref()
        .map(|p| is_websocket_upgrade(&p.headers))
        .unwrap_or(false);

    // 3. Connect upstream via shared PAR-02 routing/DNS/TLS/mTLS transport & forward exact wire bytes
    let start = Instant::now();
    let routing_cfg = load_project_routing_config(ctx.store.as_ref(), &project_id);
    let mut endpoint = TargetEndpoint::new(host, port, use_tls);
    if use_tls && !wants_ws && routing_cfg.http_protocol.enable_h2_upstream {
        endpoint.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    let mut connected = match connect_target(
        &endpoint,
        &routing_cfg,
        ctx.current_upstream_proxy().as_deref(),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            let msg = err.message.clone();
            let err_resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            )
            .into_bytes();
            let _ = client.write_all(&err_resp).await;
            let _ = client.flush().await;
            record_exchange_and_scan(
                &ctx,
                ExchangeCaptureMeta {
                    exchange_id,
                    project_id: &project_id,
                    scheme,
                    host,
                    port,
                    req_bytes: &req_bytes,
                    resp_bytes: &err_resp,
                    req_original_raw,
                    resp_original_raw: Vec::new(),
                    interim_responses_raw: Vec::new(),
                    duration_ms: start.elapsed().as_millis() as i64,
                    attribution: &attribution,
                    in_scope,
                    intercepted,
                    modified,
                    is_websocket: false,
                    error_text: msg.clone(),
                    attempt_state: "failed".into(),
                    failure_stage: err.stage.into(),
                    transforms,
                    truncated: false,
                },
            );
            return Err(msg);
        }
    };
    transforms.extend(connected.transforms);

    // Cross-leg HTTP/1.1 client -> HTTP/2 upstream upgrade when origin negotiates ALPN `h2`
    if connected.negotiated_alpn.as_deref() == Some("h2") && !wants_ws {
        let authority = if (use_tls && port == 443) || (!use_tls && port == 80) {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        let (h2_spec, h2_tr) = match http1_raw_to_h2_spec(&req_bytes, scheme, &authority) {
            Ok(pair) => pair,
            Err(e) => {
                let err_resp = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{e}",
                    e.len()
                )
                .into_bytes();
                let _ = client.write_all(&err_resp).await;
                let _ = client.flush().await;
                record_exchange_and_scan(
                    &ctx,
                    ExchangeCaptureMeta {
                        exchange_id,
                        project_id: &project_id,
                        scheme,
                        host,
                        port,
                        req_bytes: &req_bytes,
                        resp_bytes: &err_resp,
                        req_original_raw,
                        resp_original_raw: Vec::new(),
                        interim_responses_raw: Vec::new(),
                        duration_ms: start.elapsed().as_millis() as i64,
                        attribution: &attribution,
                        in_scope,
                        intercepted,
                        modified,
                        is_websocket: false,
                        error_text: e.clone(),
                        attempt_state: "failed".into(),
                        failure_stage: "h2_framing".into(),
                        transforms,
                        truncated: false,
                    },
                );
                return Err(e);
            }
        };
        transforms.push("h2.client_leg:http/1.1".to_string());
        transforms.push("h2.upstream_leg:h2".to_string());
        transforms.push("h2.upgrade:http/1.1->h2".to_string());
        transforms.extend(h2_tr);

        let limits = ctx.current_wire_limits();
        let io_timeout = std::time::Duration::from_millis(routing_cfg.io_timeout_ms.max(100));
        let (relay_tx, mut relay_rx) = mpsc::unbounded_channel::<StreamRelayMsg>();

        let h2_fut = send_h2_over_stream(
            connected.stream,
            &h2_spec,
            limits,
            io_timeout,
            Some(&ctx.events),
            &exchange_id,
            &project_id,
            Some(relay_tx),
        );
        let client_relay_fut = async {
            let mut sent_headers = false;
            let mut client_write_err: Option<String> = None;
            while let Some(msg) = relay_rx.recv().await {
                match msg {
                    StreamRelayMsg::Headers {
                        status,
                        headers,
                        end_stream,
                    } => {
                        let reason = status.canonical_reason().unwrap_or("");
                        let mut head = format!("HTTP/1.1 {} {}\r\n", status.as_u16(), reason);
                        for (k, v) in &headers {
                            if !k.as_str().eq_ignore_ascii_case("transfer-encoding")
                                && !k.as_str().eq_ignore_ascii_case("content-length")
                                && !k.as_str().eq_ignore_ascii_case("connection")
                            {
                                head.push_str(&format!(
                                    "{}: {}\r\n",
                                    k.as_str(),
                                    String::from_utf8_lossy(v.as_bytes())
                                ));
                            }
                        }
                        if end_stream {
                            head.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
                        } else {
                            head.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
                        }
                        if let Err(e) = client.write_all(head.as_bytes()).await {
                            client_write_err = Some(e.to_string());
                            break;
                        }
                        let _ = client.flush().await;
                        sent_headers = true;
                    }
                    StreamRelayMsg::Data(chunk) => {
                        if sent_headers && !chunk.is_empty() {
                            let prefix = format!("{:x}\r\n", chunk.len());
                            if let Err(e) = client.write_all(prefix.as_bytes()).await {
                                client_write_err = Some(e.to_string());
                                break;
                            }
                            if let Err(e) = client.write_all(&chunk).await {
                                client_write_err = Some(e.to_string());
                                break;
                            }
                            if let Err(e) = client.write_all(b"\r\n").await {
                                client_write_err = Some(e.to_string());
                                break;
                            }
                            let _ = client.flush().await;
                        }
                    }
                    StreamRelayMsg::Trailers(_) => {}
                    StreamRelayMsg::End => {
                        if sent_headers {
                            let _ = client.write_all(b"0\r\n\r\n").await;
                            let _ = client.flush().await;
                        }
                        break;
                    }
                    StreamRelayMsg::Reset(_) => break,
                }
            }
            client_write_err
        };

        let (h2_res, client_err) = tokio::join!(h2_fut, client_relay_fut);
        for t in h2_res.transforms {
            if !transforms.contains(&t) {
                transforms.push(t);
            }
        }
        let (attempt_state, failure_stage, error_text) = if let Some(ce) = client_err {
            (
                "incomplete".to_string(),
                "client_write".to_string(),
                format!("client write failed during H2 relay: {ce}"),
            )
        } else {
            (
                h2_res.attempt_state,
                h2_res.failure_stage,
                h2_res.error_text,
            )
        };
        record_exchange_and_scan(
            &ctx,
            ExchangeCaptureMeta {
                exchange_id,
                project_id: &project_id,
                scheme,
                host,
                port,
                req_bytes: &req_bytes,
                resp_bytes: &h2_res.reconstructed_raw,
                req_original_raw,
                resp_original_raw: Vec::new(),
                interim_responses_raw: Vec::new(),
                duration_ms: start.elapsed().as_millis() as i64,
                attribution: &attribution,
                in_scope,
                intercepted,
                modified,
                is_websocket: false,
                error_text,
                attempt_state,
                failure_stage,
                transforms,
                truncated: h2_res.truncated,
            },
        );
        return Ok(true);
    }

    let io_timeout = std::time::Duration::from_millis(routing_cfg.io_timeout_ms.max(100));
    finish_upstream_roundtrip(
        client,
        client_leftover,
        &mut connected.stream,
        io_timeout,
        exchange_id,
        scheme,
        host,
        port,
        &project_id,
        &req_bytes,
        req_original_raw,
        transforms,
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

#[allow(clippy::too_many_arguments)]
async fn finish_upstream_roundtrip<C, U>(
    client: &mut C,
    client_leftover: &mut Vec<u8>,
    upstream: &mut U,
    io_timeout: std::time::Duration,
    exchange_id: String,
    scheme: &str,
    host: &str,
    port: u16,
    project_id: &str,
    req_bytes: &[u8],
    req_original_raw: Vec<u8>,
    mut transforms: Vec<String>,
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
    if let Err(e) = upstream.write_all(req_bytes).await.and_then(|_| Ok(())) {
        let err = format!("upstream write error: {e}");
        let err_resp = format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
            err.len()
        )
        .into_bytes();
        let _ = client.write_all(&err_resp).await;
        let _ = client.flush().await;
        record_exchange_and_scan(
            ctx,
            ExchangeCaptureMeta {
                exchange_id,
                project_id,
                scheme,
                host,
                port,
                req_bytes,
                resp_bytes: &err_resp,
                req_original_raw,
                resp_original_raw: Vec::new(),
                interim_responses_raw: Vec::new(),
                duration_ms: start.elapsed().as_millis() as i64,
                attribution,
                in_scope,
                intercepted,
                modified,
                is_websocket: false,
                error_text: err.clone(),
                attempt_state: "failed".into(),
                failure_stage: "upstream_write".into(),
                transforms,
                truncated: false,
            },
        );
        return Err(err);
    }
    if let Err(e) = upstream.flush().await {
        let err = format!("upstream flush error: {e}");
        let err_resp = format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
            err.len()
        )
        .into_bytes();
        let _ = client.write_all(&err_resp).await;
        let _ = client.flush().await;
        record_exchange_and_scan(
            ctx,
            ExchangeCaptureMeta {
                exchange_id,
                project_id,
                scheme,
                host,
                port,
                req_bytes,
                resp_bytes: &err_resp,
                req_original_raw,
                resp_original_raw: Vec::new(),
                interim_responses_raw: Vec::new(),
                duration_ms: start.elapsed().as_millis() as i64,
                attribution,
                in_scope,
                intercepted,
                modified,
                is_websocket: false,
                error_text: err.clone(),
                attempt_state: "failed".into(),
                failure_stage: "upstream_write".into(),
                transforms,
                truncated: false,
            },
        );
        return Err(err);
    }

    let mut upstream_leftover = Vec::new();
    let limits = ctx.current_wire_limits();

    // Live SSE / streaming HTTP/1.1 pass-through: when response intercept and response rewrites
    // are inactive, inspect response headers first so `text/event-stream` flushes live to client
    // and UI BEFORE upstream EOF while enforcing bounded storage retention!
    let has_resp_rewrites = rewrite_rules
        .iter()
        .any(|r| r.enabled && r.direction == RewriteDirection::Response);
    let can_live_stream = !wants_ws
        && !has_resp_rewrites
        && !ctx
            .intercept
            .should_intercept(InterceptKind::HttpResponse, in_scope);

    let mut header_timed_out = false;
    if can_live_stream {
        let mut hdr_chunk = [0u8; 4096];
        let mut header_end_pos = None;
        while upstream_leftover.len() < limits.max_header_bytes {
            if let Some((_, body_off, _)) = find_header_end(&upstream_leftover) {
                header_end_pos = Some(body_off);
                break;
            }
            match tokio::time::timeout(io_timeout, upstream.read(&mut hdr_chunk)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => upstream_leftover.extend_from_slice(&hdr_chunk[..n]),
                Ok(Err(_)) => break,
                Err(_) => {
                    header_timed_out = true;
                    break;
                }
            }
        }
        if let Some(body_off) = header_end_pos {
            let is_sse = parse_raw_response(&upstream_leftover[..body_off])
                .ok()
                .map(|r| {
                    header_value(&r.headers, "content-type")
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains("text/event-stream")
                })
                .unwrap_or(false);
            if is_sse {
                transforms.push("stream.sse_live_passthrough".to_string());
                let mut captured = upstream_leftover[..body_off].to_vec();
                let mut client_write_err: Option<String> = None;
                if let Err(e) = client.write_all(&upstream_leftover).await {
                    client_write_err = Some(e.to_string());
                } else {
                    let _ = client.flush().await;
                }
                let initial_body = &upstream_leftover[body_off..];
                let mut body_captured_len = 0usize;
                let mut total_body_seen = initial_body.len();
                let mut truncated = false;
                let mut seq = 0u64;

                if !initial_body.is_empty() {
                    let take = limits.max_body_bytes.min(initial_body.len());
                    captured.extend_from_slice(&initial_body[..take]);
                    body_captured_len += take;
                    if take < initial_body.len() {
                        truncated = true;
                    }
                    seq += 1;
                    let _ = ctx.events.send(NodeEvent::StreamChunk {
                        exchange_id: exchange_id.clone(),
                        project_id: project_id.to_string(),
                        seq,
                        bytes_received: total_body_seen,
                        chunk_preview: String::from_utf8_lossy(
                            &initial_body[..initial_body.len().min(256)],
                        )
                        .to_string(),
                        done: false,
                        truncated,
                    });
                }

                let mut read_buf = [0u8; 4096];
                let mut stream_err: Option<String> = None;
                if client_write_err.is_none() {
                    loop {
                        match upstream.read(&mut read_buf).await {
                            Ok(0) => break,
                            Ok(n) => {
                                let slice = &read_buf[..n];
                                total_body_seen += n;
                                if let Err(e) = client.write_all(slice).await {
                                    client_write_err = Some(e.to_string());
                                    break;
                                }
                                let _ = client.flush().await;
                                if body_captured_len < limits.max_body_bytes {
                                    let take = (limits.max_body_bytes - body_captured_len).min(n);
                                    captured.extend_from_slice(&slice[..take]);
                                    body_captured_len += take;
                                    if take < n {
                                        truncated = true;
                                    }
                                } else {
                                    truncated = true;
                                }
                                seq += 1;
                                let _ = ctx.events.send(NodeEvent::StreamChunk {
                                    exchange_id: exchange_id.clone(),
                                    project_id: project_id.to_string(),
                                    seq,
                                    bytes_received: total_body_seen,
                                    chunk_preview: String::from_utf8_lossy(
                                        &slice[..slice.len().min(256)],
                                    )
                                    .to_string(),
                                    done: false,
                                    truncated,
                                });
                            }
                            Err(e) => {
                                stream_err = Some(e.to_string());
                                break;
                            }
                        }
                    }
                }

                let _ = ctx.events.send(NodeEvent::StreamChunk {
                    exchange_id: exchange_id.clone(),
                    project_id: project_id.to_string(),
                    seq: seq + 1,
                    bytes_received: total_body_seen,
                    chunk_preview: String::new(),
                    done: true,
                    truncated,
                });

                let (attempt_state, failure_stage, error_text) = if let Some(ce) = client_write_err
                {
                    (
                        "incomplete".to_string(),
                        "client_write".to_string(),
                        format!("client disconnected during SSE stream: {ce}"),
                    )
                } else if let Some(se) = stream_err {
                    (
                        "incomplete".to_string(),
                        "upstream_read".to_string(),
                        format!("upstream error during SSE stream: {se}"),
                    )
                } else if truncated {
                    (
                        "truncated".to_string(),
                        "limit".to_string(),
                        format!(
                            "SSE stream exceeded retention limit ({} bytes); partial transcript saved",
                            limits.max_body_bytes
                        ),
                    )
                } else {
                    ("completed".to_string(), String::new(), String::new())
                };

                record_exchange_and_scan(
                    ctx,
                    ExchangeCaptureMeta {
                        exchange_id,
                        project_id,
                        scheme,
                        host,
                        port,
                        req_bytes,
                        resp_bytes: &captured,
                        req_original_raw,
                        resp_original_raw: Vec::new(),
                        interim_responses_raw: Vec::new(),
                        duration_ms: start.elapsed().as_millis() as i64,
                        attribution,
                        in_scope,
                        intercepted,
                        modified,
                        is_websocket: false,
                        error_text,
                        attempt_state,
                        failure_stage,
                        transforms,
                        truncated,
                    },
                );
                return Ok(true);
            }
        }
    }

    // The routing `io_timeout_ms` bounds upstream inactivity (time without a new byte), not
    // the whole transfer, so slow-but-steady downloads still complete.
    let read_result = if header_timed_out {
        Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
    } else {
        read_raw_http_response_detailed(
            &mut IdleDeadlineReader::new(&mut *upstream, io_timeout),
            &mut upstream_leftover,
            method,
            limits,
        )
        .await
    };
    let wire_resp = match read_result {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            let err = format!(
                "upstream idle timeout: no response bytes for {} ms ({} bytes received before the stall)",
                io_timeout.as_millis(),
                upstream_leftover.len()
            );
            // Once a response head has arrived, mirror exactly what the origin sent and close,
            // as a direct client would see it; otherwise answer with a labelled 504.
            let mirrored = find_header_end(&upstream_leftover).is_some();
            let client_bytes = if mirrored {
                upstream_leftover.clone()
            } else {
                format!(
                    "HTTP/1.1 504 Gateway Timeout\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                    err.len()
                )
                .into_bytes()
            };
            let _ = client.write_all(&client_bytes).await;
            let _ = client.flush().await;
            record_exchange_and_scan(
                ctx,
                ExchangeCaptureMeta {
                    exchange_id,
                    project_id,
                    scheme,
                    host,
                    port,
                    req_bytes,
                    resp_bytes: &upstream_leftover,
                    req_original_raw,
                    resp_original_raw: Vec::new(),
                    interim_responses_raw: Vec::new(),
                    duration_ms: start.elapsed().as_millis() as i64,
                    attribution,
                    in_scope,
                    intercepted,
                    modified,
                    is_websocket: false,
                    error_text: err.clone(),
                    attempt_state: if mirrored { "incomplete" } else { "failed" }.into(),
                    failure_stage: "timeout".into(),
                    transforms,
                    truncated: false,
                },
            );
            return Err(err);
        }
        Err(e) => {
            let err = format!("upstream read error: {e}");
            let err_resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                err.len()
            )
            .into_bytes();
            let _ = client.write_all(&err_resp).await;
            let _ = client.flush().await;
            record_exchange_and_scan(
                ctx,
                ExchangeCaptureMeta {
                    exchange_id,
                    project_id,
                    scheme,
                    host,
                    port,
                    req_bytes,
                    resp_bytes: &upstream_leftover,
                    req_original_raw,
                    resp_original_raw: Vec::new(),
                    interim_responses_raw: Vec::new(),
                    duration_ms: start.elapsed().as_millis() as i64,
                    attribution,
                    in_scope,
                    intercepted,
                    modified,
                    is_websocket: false,
                    error_text: err.clone(),
                    attempt_state: "failed".into(),
                    failure_stage: "upstream_read".into(),
                    transforms,
                    truncated: false,
                },
            );
            return Err(err);
        }
    };
    let duration_ms = start.elapsed().as_millis() as i64;

    if !wire_resp.interim_raw.is_empty() {
        transforms.push(format!(
            "wire.interim_responses:{}",
            wire_resp.interim_raw.len()
        ));
    }
    if !wire_resp.trailers.is_empty() {
        transforms.push(format!("wire.chunked_trailers:{}", wire_resp.trailers.len()));
    }

    let mut attempt_state = wire_resp.completeness.attempt_state().to_string();
    let mut failure_stage = wire_resp.completeness.failure_stage().to_string();
    let mut error_text = wire_resp.completeness.describe();
    let truncated = wire_resp.completeness.is_truncated();

    let raw_resp = wire_resp.raw;
    let interim_raw = wire_resp.interim_raw;

    // 4. Byte-safe Response Match & Replace
    let (mut resp_bytes, resp_rewrites) =
        apply_rewrite_rules_with_trace(&raw_resp, rewrite_rules, RewriteDirection::Response);
    if !resp_rewrites.is_empty() {
        modified = true;
        transforms.extend(resp_rewrites);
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
                    transforms.push("intercept.response_edit".to_string());
                }
            }
            InterceptDecision::Drop => {
                resp_bytes = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 32\r\nConnection: close\r\n\r\nResponse dropped by Spidertron!!".to_vec();
                attempt_state = "dropped".into();
                failure_stage = "intercept_drop".into();
                error_text = "response dropped by intercept".into();
                modified = true;
            }
        }
    }

    let resp_original_raw = if raw_resp != resp_bytes {
        raw_resp
    } else {
        Vec::new()
    };

    let is_ws_101 = wants_ws
        && parse_raw_response(&resp_bytes)
            .map(|r| r.status_code == 101)
            .unwrap_or(false);

    // A client that gave up while the origin was slow has usually closed its socket. The first
    // write to such a socket still succeeds locally, so check before writing.
    let client_closed = client_input_closed(client, client_leftover);

    // 5. Deliver interim 1xx responses + final response bytes to client.
    // Even if the client disconnects mid-write, ALWAYS record the upstream exchange!
    let mut client_write_err: Option<String> = None;
    for interim in &interim_raw {
        if let Err(e) = client.write_all(interim).await {
            client_write_err = Some(format!("client interim write error: {e}"));
            break;
        }
    }
    if client_write_err.is_none() && !resp_bytes.is_empty() {
        if let Err(e) = client.write_all(&resp_bytes).await {
            client_write_err = Some(format!("client write error: {e}"));
        } else if let Err(e) = client.flush().await {
            client_write_err = Some(format!("client flush error: {e}"));
        }
    }

    if let Some(ref cw_err) = client_write_err {
        if attempt_state == "completed" {
            attempt_state = "incomplete".into();
            failure_stage = "client_write".into();
        }
        if error_text.is_empty() {
            error_text = cw_err.clone();
        } else {
            error_text = format!("{error_text}; {cw_err}");
        }
    } else if let Some(reason) = client_closed {
        let note = format!(
            "client closed its side of the connection ({reason}) before the response was written; \
             delivery is unconfirmed (a client that only half-closed still receives it)"
        );
        if attempt_state == "completed" {
            attempt_state = "incomplete".into();
            failure_stage = "client_disconnect".into();
        }
        error_text = if error_text.is_empty() { note } else { format!("{error_text}; {note}") };
    }

    // 6. Log EVERY outbound + inbound exchange (including partial/truncated/failed/client-disconnect)
    let recorded_id = record_exchange_and_scan(
        ctx,
        ExchangeCaptureMeta {
            exchange_id,
            project_id,
            scheme,
            host,
            port,
            req_bytes,
            resp_bytes: &resp_bytes,
            req_original_raw,
            resp_original_raw,
            interim_responses_raw: interim_raw,
            duration_ms,
            attribution,
            in_scope,
            intercepted,
            modified,
            is_websocket: is_ws_101,
            error_text,
            attempt_state,
            failure_stage,
            transforms,
            truncated,
        },
    );

    if let Some(cw_err) = client_write_err {
        return Err(cw_err);
    }

    // 7. WebSocket 101 tunnel with full RFC 6455 frame logging, interception, and live injection
    if is_ws_101 {
        proxy_websocket_tunnel(
            client,
            client_leftover,
            upstream,
            &mut upstream_leftover,
            project_id,
            &recorded_id,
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

    let close_due_to_wire = !wire_resp.completeness.is_complete();
    Ok(close_due_to_wire || should_close_connection(req_bytes, &resp_bytes))
}

/// Upstream reader that fails with `ErrorKind::TimedOut` once no byte has arrived for `idle`.
/// The deadline restarts after every successful read, so it limits a stall, not a transfer.
struct IdleDeadlineReader<'a, R> {
    inner: &'a mut R,
    idle: std::time::Duration,
    deadline: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl<'a, R> IdleDeadlineReader<'a, R> {
    fn new(inner: &'a mut R, idle: std::time::Duration) -> Self {
        Self {
            inner,
            idle,
            deadline: Box::pin(tokio::time::sleep(idle)),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for IdleDeadlineReader<'_, R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        match std::pin::Pin::new(&mut *this.inner).poll_read(cx, buf) {
            std::task::Poll::Ready(res) => {
                let next = tokio::time::Instant::now() + this.idle;
                this.deadline.as_mut().reset(next);
                std::task::Poll::Ready(res)
            }
            std::task::Poll::Pending => match std::future::Future::poll(this.deadline.as_mut(), cx) {
                std::task::Poll::Ready(()) => std::task::Poll::Ready(Err(
                    std::io::Error::from(std::io::ErrorKind::TimedOut),
                )),
                std::task::Poll::Pending => std::task::Poll::Pending,
            },
        }
    }
}

/// Non-blocking look at the client side just before a response is written. End-of-stream or an
/// error means the client closed (or half-closed) while the request was outstanding. Readable
/// bytes are pipelined requests and are kept in `leftover` for the next read.
fn client_input_closed<C: AsyncRead + Unpin>(client: &mut C, leftover: &mut Vec<u8>) -> Option<String> {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut tmp = [0u8; 8192];
    for _ in 0..64 {
        let mut buf = tokio::io::ReadBuf::new(&mut tmp);
        match std::pin::Pin::new(&mut *client).poll_read(&mut cx, &mut buf) {
            std::task::Poll::Ready(Ok(())) if buf.filled().is_empty() => {
                return Some("end of stream".to_string())
            }
            std::task::Poll::Ready(Ok(())) => leftover.extend_from_slice(buf.filled()),
            std::task::Poll::Ready(Err(e)) => return Some(e.to_string()),
            std::task::Poll::Pending => return None,
        }
    }
    None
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

fn record_exchange_and_scan(ctx: &Arc<ProxyContext>, meta: ExchangeCaptureMeta<'_>) -> String {
    // Backstop for paths that store client bytes directly (incomplete or malformed reads):
    // a Spidertron credential presented to the proxy never lands in History.
    let redacted_req = redact_proxy_credentials(meta.req_bytes);
    let req_bytes: &[u8] = redacted_req.as_deref().unwrap_or(meta.req_bytes);
    let req_original_raw = redact_proxy_credentials(&meta.req_original_raw).unwrap_or(meta.req_original_raw);
    let parsed_req = parse_raw_request(req_bytes).ok();
    let parsed_resp = parse_raw_response(meta.resp_bytes).ok();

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

    let exchange_id = meta.exchange_id;
    let new_ex = NewExchange {
        id: exchange_id.clone(),
        project_id: meta.project_id.to_string(),
        scheme: meta.scheme.to_string(),
        host: meta.host.to_string(),
        port: meta.port,
        method,
        path,
        query,
        http_version,
        status_code,
        content_type,
        duration_ms: meta.duration_ms,
        req_raw: req_bytes.to_vec(),
        resp_raw: meta.resp_bytes.to_vec(),
        req_original_raw,
        resp_original_raw: meta.resp_original_raw,
        interim_responses_raw: meta.interim_responses_raw,
        req_headers,
        resp_headers,
        source: if meta.intercepted {
            TrafficSource::Intercept
        } else {
            TrafficSource::Proxy
        },
        attribution: meta.attribution.clone(),
        parent_exchange_id: None,
        in_scope: meta.in_scope,
        intercepted: meta.intercepted,
        modified: meta.modified,
        is_websocket: meta.is_websocket,
        tags: vec![],
        notes: String::new(),
        error_text: meta.error_text,
        attempt_state: meta.attempt_state,
        failure_stage: meta.failure_stage,
        transforms: meta.transforms,
        truncated: meta.truncated,
        created_at_ms: now_ms(),
    };

    // Evaluate ordered PAR-04 capture exclusion rules ONLY on clean completed attempts
    // so capture exclusions NEVER hide transport, TLS, framing, or storage failures!
    if new_ex.error_text.is_empty() && new_ex.attempt_state == "completed" {
        if let Ok(Some(policy_json)) = ctx
            .store
            .get_meta(&format!("capture_policy:{}", meta.project_id))
        {
            if let Ok(policy) =
                serde_json::from_str::<spidertron_core::httpql::CapturePolicy>(&policy_json)
            {
                if !policy.capture_rules.is_empty() {
                    let req_t = String::from_utf8_lossy(&new_ex.req_raw);
                    let resp_t = String::from_utf8_lossy(&new_ex.resp_raw);
                    let req_h = new_ex
                        .req_headers
                        .iter()
                        .map(|h| format!("{}: {}", h.name, h.value))
                        .collect::<Vec<_>>()
                        .join("\n");
                    let resp_h = new_ex
                        .resp_headers
                        .iter()
                        .map(|h| format!("{}: {}", h.name, h.value))
                        .collect::<Vec<_>>()
                        .join("\n");
                    let view = spidertron_core::httpql::HttpExchangeView {
                        sequence_num: 0,
                        scheme: &new_ex.scheme,
                        host: &new_ex.host,
                        port: new_ex.port,
                        method: &new_ex.method,
                        path: &new_ex.path,
                        query: &new_ex.query,
                        protocol: &new_ex.http_version,
                        status_code: new_ex.status_code,
                        content_type: &new_ex.content_type,
                        req_len: new_ex.req_raw.len() as i64,
                        resp_len: new_ex.resp_raw.len() as i64,
                        duration_ms: new_ex.duration_ms,
                        source: new_ex.source.as_str(),
                        actor_name: &new_ex.attribution.actor_name,
                        actor_kind: new_ex.attribution.actor_kind.as_str(),
                        actor_basis: new_ex.attribution.basis.as_str(),
                        task_id: new_ex.attribution.task_id.as_deref(),
                        tags: &new_ex.tags,
                        note: &new_ex.notes,
                        in_scope: new_ex.in_scope,
                        is_websocket: new_ex.is_websocket,
                        attempt_state: &new_ex.attempt_state,
                        failure_stage: &new_ex.failure_stage,
                        error_text: &new_ex.error_text,
                        req_text: &req_t,
                        resp_text: &resp_t,
                        req_headers_text: &req_h,
                        resp_headers_text: &resp_h,
                    };
                    let (should_keep, _rule) = policy.should_capture(&view);
                    if !should_keep {
                        return exchange_id;
                    }
                }
            }
        }
    }

    match ctx.store.insert_exchange(&new_ex) {
        Ok(summary) => {
            let _ = ctx.events.send(NodeEvent::ExchangeRecorded(summary));
            if !meta.resp_bytes.is_empty() && parsed_resp.is_some() {
                let store_c = Arc::clone(&ctx.store);
                let events_c = ctx.events.clone();
                let pid = meta.project_id.to_string();
                let eid = exchange_id.clone();
                let tid = meta.attribution.task_id.clone();
                tokio::spawn(async move {
                    run_passive_checks(store_c, events_c, &pid, &eid, tid);
                });
            }
        }
        Err(err) => warn!("failed to record proxy exchange {exchange_id}: {err}"),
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

#[cfg(test)]
mod credential_tests {
    use super::*;

    fn basic(user_pass: &str) -> String {
        format!("Basic {}", STANDARD.encode(user_pass))
    }

    #[test]
    fn a_spidertron_credential_is_redacted_and_everything_else_kept() {
        let token = "spdr_00112233445566778899aabbccddeeff";
        let raw = format!(
            "GET http://t.invalid/x HTTP/1.1\r\nHost: t.invalid\r\nproxy-AUTHORIZATION: {}\r\nX-Bin: keep\r\n\r\nbody:{token}",
            basic(&format!("task-1:{token}"))
        );
        let clean = redact_proxy_credentials(raw.as_bytes()).expect("redacted");
        let text = String::from_utf8(clean).unwrap();
        assert!(!text.contains(&STANDARD.encode(format!("task-1:{token}"))));
        assert!(text.contains("proxy-AUTHORIZATION: Basic [redacted spidertron credential]\r\nX-Bin: keep\r\n\r\n"));
        // The body is not a header: it is kept byte for byte.
        assert!(text.ends_with(&format!("body:{token}")));

        // A plain `actor:task` claim carries no secret and stays as sent.
        let claim = format!("GET / HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n", basic("fabian:task-1"));
        assert!(redact_proxy_credentials(claim.as_bytes()).is_none());
        assert!(redact_proxy_credentials(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").is_none());
        // A malformed header is left alone rather than guessed at.
        assert!(redact_proxy_credentials(b"GET / HTTP/1.1\r\nProxy-Authorization: Basic !!!\r\n\r\n").is_none());
    }

    #[test]
    fn proxy_basic_credentials_accept_any_scheme_case() {
        let headers = vec![spidertron_core::http::RawHeader {
            name: "Proxy-Authorization".into(),
            value: format!("bAsIc {}", STANDARD.encode(" daybreak : t-1 ")),
        }];
        assert_eq!(proxy_basic_credentials(&headers), Some(("daybreak".into(), "t-1".into())));
        let bearer = vec![spidertron_core::http::RawHeader { name: "Proxy-Authorization".into(), value: "Bearer x".into() }];
        assert_eq!(proxy_basic_credentials(&bearer), None);
    }
}
