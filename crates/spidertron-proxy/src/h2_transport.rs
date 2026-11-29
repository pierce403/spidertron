use crate::events::NodeEvent;
use crate::intercept::{InterceptDecision, InterceptKind};
use crate::proxy::ProxyContext;
use crate::scanner::run_passive_checks;
use crate::transport::{
    connect_target, load_project_routing_config, BoxedStream, TargetEndpoint,
};
use crate::wire::{read_raw_http_response_detailed, WireReadLimits};
use bytes::{BufMut, Bytes, BytesMut};
use h2::Reason;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, TrafficSource};
use spidertron_core::http::{
    decoded_body_view_bounded, find_header_end, parse_raw_request, parse_raw_response, RawHeader,
    DEFAULT_MAX_DECODED_BYTES,
};
use spidertron_core::scope::is_in_scope;
use spidertron_store::NewExchange;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc};
use tracing::debug;

const H2_CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Debug, Clone)]
pub struct H2RequestSpec {
    pub method: String,
    pub scheme: String,
    pub authority: String,
    pub path: String,
    pub headers: Vec<RawHeader>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct H2ResponseResult {
    pub status_code: Option<u16>,
    pub headers: Vec<RawHeader>,
    pub trailers: Vec<RawHeader>,
    pub body: Vec<u8>,
    pub reconstructed_raw: Vec<u8>,
    pub attempt_state: String,
    pub failure_stage: String,
    pub error_text: String,
    pub truncated: bool,
    pub transforms: Vec<String>,
    pub flow_control_releases: usize,
    pub stream_id: Option<u32>,
}

pub enum StreamRelayMsg {
    Headers {
        status: StatusCode,
        headers: HeaderMap,
        end_stream: bool,
    },
    Data(Bytes),
    Trailers(HeaderMap),
    Reset(Reason),
    End,
}

fn is_h2_forbidden_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
            | "host"
    )
}

pub fn format_h2_request_reconstructed(
    method: &str,
    scheme: &str,
    authority: &str,
    path: &str,
    headers: &[RawHeader],
    body: &[u8],
    trailers: &[RawHeader],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(format!("{method} {path} HTTP/2\r\n").as_bytes());
    out.extend_from_slice(format!(":method: {method}\r\n").as_bytes());
    out.extend_from_slice(format!(":scheme: {scheme}\r\n").as_bytes());
    out.extend_from_slice(format!(":authority: {authority}\r\n").as_bytes());
    out.extend_from_slice(format!(":path: {path}\r\n").as_bytes());
    for h in headers {
        out.extend_from_slice(format!("{}: {}\r\n", h.name, h.value).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    if !trailers.is_empty() {
        out.extend_from_slice(b"\r\n");
        for t in trailers {
            out.extend_from_slice(format!("Trailer {}: {}\r\n", t.name, t.value).as_bytes());
        }
    }
    out
}

pub fn format_h2_response_reconstructed(
    status: u16,
    headers: &[RawHeader],
    body: &[u8],
    trailers: &[RawHeader],
) -> Vec<u8> {
    let reason = StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("");
    let mut out = Vec::with_capacity(256 + body.len());
    if reason.is_empty() {
        out.extend_from_slice(format!("HTTP/2 {status}\r\n").as_bytes());
    } else {
        out.extend_from_slice(format!("HTTP/2 {status} {reason}\r\n").as_bytes());
    }
    out.extend_from_slice(format!(":status: {status}\r\n").as_bytes());
    for h in headers {
        out.extend_from_slice(format!("{}: {}\r\n", h.name, h.value).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    if !trailers.is_empty() {
        out.extend_from_slice(b"\r\n");
        for t in trailers {
            out.extend_from_slice(format!("Trailer {}: {}\r\n", t.name, t.value).as_bytes());
        }
    }
    out
}

/// Convert a raw HTTP/1-style request buffer into an `H2RequestSpec` explicitly recording
/// any hop-by-hop headers stripped per RFC 9113 Section 8.2.2.
pub fn http1_raw_to_h2_spec(
    raw: &[u8],
    scheme: &str,
    default_authority: &str,
) -> Result<(H2RequestSpec, Vec<String>), String> {
    let parsed = parse_raw_request(raw).map_err(|e| format!("invalid request for HTTP/2: {e}"))?;
    let mut transforms = Vec::new();
    let mut authority = default_authority.to_string();
    let mut headers = Vec::new();

    for h in &parsed.headers {
        if h.name.eq_ignore_ascii_case("host") {
            if !h.value.trim().is_empty() {
                authority = h.value.trim().to_string();
            }
            continue;
        }
        if is_h2_forbidden_hop_header(&h.name) {
            transforms.push(format!("h2.strip_hop_header:{}", h.name.to_ascii_lowercase()));
            continue;
        }
        if h.name.starts_with(':') {
            return Err(format!(
                "pseudoheader '{}' in HTTP/1 text requires raw_h2_headers research mode",
                h.name
            ));
        }
        headers.push(RawHeader {
            name: h.name.to_ascii_lowercase(),
            value: h.value.clone(),
        });
    }

    let body = raw[parsed.body_offset..].to_vec();
    let path = if parsed.query.is_empty() {
        parsed.path.clone()
    } else {
        format!("{}?{}", parsed.path, parsed.query)
    };

    Ok((
        H2RequestSpec {
            method: parsed.method,
            scheme: scheme.to_string(),
            authority,
            path,
            headers,
            body,
        },
        transforms,
    ))
}

/// Send one HTTP/2 request over an already-connected stream (TLS ALPN `h2`, `h2c`, or
/// deliberate `http2_no_alpn`), streaming response DATA frames before EOF via `relay_tx`
/// and `NodeEvent::StreamChunk` while honoring `WireReadLimits` and `io_timeout`.
pub async fn send_h2_over_stream(
    stream: BoxedStream,
    req_spec: &H2RequestSpec,
    limits: WireReadLimits,
    io_timeout: Duration,
    events: Option<&broadcast::Sender<NodeEvent>>,
    exchange_id: &str,
    project_id: &str,
    relay_tx: Option<mpsc::UnboundedSender<StreamRelayMsg>>,
) -> H2ResponseResult {
    let mut transforms = vec!["protocol.h2_reconstructed_view".to_string()];

    let (mut send_req, conn) = match tokio::time::timeout(io_timeout, h2::client::handshake(stream))
        .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            return H2ResponseResult {
                status_code: None,
                headers: Vec::new(),
                trailers: Vec::new(),
                body: Vec::new(),
                reconstructed_raw: Vec::new(),
                attempt_state: "failed".into(),
                failure_stage: "h2_handshake".into(),
                error_text: format!("HTTP/2 client handshake failed: {e}"),
                truncated: false,
                transforms,
                flow_control_releases: 0,
                stream_id: None,
            };
        }
        Err(_) => {
            return H2ResponseResult {
                status_code: None,
                headers: Vec::new(),
                trailers: Vec::new(),
                body: Vec::new(),
                reconstructed_raw: Vec::new(),
                attempt_state: "failed".into(),
                failure_stage: "timeout".into(),
                error_text: "HTTP/2 client handshake timed out".into(),
                truncated: false,
                transforms,
                flow_control_releases: 0,
                stream_id: None,
            };
        }
    };

    let (goaway_tx, mut goaway_rx) = tokio::sync::oneshot::channel::<String>();
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            let _ = goaway_tx.send(format!("{e}"));
        }
    });

    let method = match Method::from_bytes(req_spec.method.as_bytes()) {
        Ok(m) => m,
        Err(e) => {
            return H2ResponseResult {
                status_code: None,
                headers: Vec::new(),
                trailers: Vec::new(),
                body: Vec::new(),
                reconstructed_raw: Vec::new(),
                attempt_state: "failed".into(),
                failure_stage: "h2_framing".into(),
                error_text: format!("invalid HTTP/2 :method '{}': {e}", req_spec.method),
                truncated: false,
                transforms,
                flow_control_releases: 0,
                stream_id: None,
            };
        }
    };

    let uri_str = format!("{}://{}{}", req_spec.scheme, req_spec.authority, req_spec.path);
    let uri = match uri_str.parse::<Uri>() {
        Ok(u) => u,
        Err(e) => {
            return H2ResponseResult {
                status_code: None,
                headers: Vec::new(),
                trailers: Vec::new(),
                body: Vec::new(),
                reconstructed_raw: Vec::new(),
                attempt_state: "failed".into(),
                failure_stage: "h2_framing".into(),
                error_text: format!("invalid HTTP/2 URI '{uri_str}': {e}"),
                truncated: false,
                transforms,
                flow_control_releases: 0,
                stream_id: None,
            };
        }
    };

    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .version(Version::HTTP_2);
    for h in &req_spec.headers {
        if is_h2_forbidden_hop_header(&h.name) {
            continue;
        }
        let Ok(hn) = HeaderName::from_bytes(h.name.to_ascii_lowercase().as_bytes()) else {
            return H2ResponseResult {
                status_code: None,
                headers: Vec::new(),
                trailers: Vec::new(),
                body: Vec::new(),
                reconstructed_raw: Vec::new(),
                attempt_state: "failed".into(),
                failure_stage: "h2_framing".into(),
                error_text: format!(
                    "invalid HTTP/2 header name '{}' (use raw_h2_headers research mode for malformed headers)",
                    h.name
                ),
                truncated: false,
                transforms,
                flow_control_releases: 0,
                stream_id: None,
            };
        };
        let Ok(hv) = HeaderValue::from_str(&h.value) else {
            return H2ResponseResult {
                status_code: None,
                headers: Vec::new(),
                trailers: Vec::new(),
                body: Vec::new(),
                reconstructed_raw: Vec::new(),
                attempt_state: "failed".into(),
                failure_stage: "h2_framing".into(),
                error_text: format!(
                    "invalid HTTP/2 header value for '{}' (use raw_h2_headers research mode)",
                    h.name
                ),
                truncated: false,
                transforms,
                flow_control_releases: 0,
                stream_id: None,
            };
        };
        builder = builder.header(hn, hv);
    }

    let request = match builder.body(()) {
        Ok(r) => r,
        Err(e) => {
            return H2ResponseResult {
                status_code: None,
                headers: Vec::new(),
                trailers: Vec::new(),
                body: Vec::new(),
                reconstructed_raw: Vec::new(),
                attempt_state: "failed".into(),
                failure_stage: "h2_framing".into(),
                error_text: format!("HTTP/2 request build failed: {e}"),
                truncated: false,
                transforms,
                flow_control_releases: 0,
                stream_id: None,
            };
        }
    };

    let end_stream = req_spec.body.is_empty();
    let (resp_fut, mut send_stream) = match send_req.send_request(request, end_stream) {
        Ok(pair) => pair,
        Err(e) => {
            return H2ResponseResult {
                status_code: None,
                headers: Vec::new(),
                trailers: Vec::new(),
                body: Vec::new(),
                reconstructed_raw: Vec::new(),
                attempt_state: "failed".into(),
                failure_stage: if e.is_go_away() { "h2_goaway" } else { "upstream_write" }.into(),
                error_text: format!("HTTP/2 send_request failed: {e}"),
                truncated: false,
                transforms,
                flow_control_releases: 0,
                stream_id: None,
            };
        }
    };
    let stream_id = Some(send_stream.stream_id().as_u32());
    if let Some(sid) = stream_id {
        transforms.push(format!("h2.upstream_stream_id:{sid}"));
    }

    if !end_stream {
        if let Err(e) = send_stream.send_data(Bytes::copy_from_slice(&req_spec.body), true) {
            return H2ResponseResult {
                status_code: None,
                headers: Vec::new(),
                trailers: Vec::new(),
                body: Vec::new(),
                reconstructed_raw: Vec::new(),
                attempt_state: "failed".into(),
                failure_stage: if e.is_reset() { "h2_reset" } else { "upstream_write" }.into(),
                error_text: format!("HTTP/2 DATA send failed: {e}"),
                truncated: false,
                transforms,
                flow_control_releases: 0,
                stream_id,
            };
        }
    }

    let response = match tokio::time::timeout(io_timeout, resp_fut).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let stage = if e.is_go_away() {
                "h2_goaway"
            } else if e.is_reset() {
                "h2_reset"
            } else {
                "upstream_read"
            };
            if let Some(ref tx) = relay_tx {
                let _ = tx.send(StreamRelayMsg::Reset(
                    e.reason().unwrap_or(Reason::INTERNAL_ERROR),
                ));
            }
            let conn_err = goaway_rx.try_recv().ok();
            let err_msg = match conn_err {
                Some(ce) => format!("HTTP/2 response error: {e} (conn: {ce})"),
                None => format!("HTTP/2 response error: {e}"),
            };
            return H2ResponseResult {
                status_code: None,
                headers: Vec::new(),
                trailers: Vec::new(),
                body: Vec::new(),
                reconstructed_raw: Vec::new(),
                attempt_state: "failed".into(),
                failure_stage: stage.into(),
                error_text: err_msg,
                truncated: false,
                transforms,
                flow_control_releases: 0,
                stream_id,
            };
        }
        Err(_) => {
            if let Some(ref tx) = relay_tx {
                let _ = tx.send(StreamRelayMsg::Reset(Reason::CANCEL));
            }
            return H2ResponseResult {
                status_code: None,
                headers: Vec::new(),
                trailers: Vec::new(),
                body: Vec::new(),
                reconstructed_raw: Vec::new(),
                attempt_state: "failed".into(),
                failure_stage: "timeout".into(),
                error_text: format!("HTTP/2 response headers timed out ({}ms)", io_timeout.as_millis()),
                truncated: false,
                transforms,
                flow_control_releases: 0,
                stream_id,
            };
        }
    };

    let status_code = response.status().as_u16();
    let resp_headers_map = response.headers().clone();
    let resp_headers: Vec<RawHeader> = resp_headers_map
        .iter()
        .map(|(k, v)| RawHeader {
            name: k.as_str().to_string(),
            value: String::from_utf8_lossy(v.as_bytes()).to_string(),
        })
        .collect();
    let mut recv_body = response.into_body();

    if let Some(ref tx) = relay_tx {
        let _ = tx.send(StreamRelayMsg::Headers {
            status: StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK),
            headers: resp_headers_map,
            end_stream: recv_body.is_end_stream(),
        });
    }

    let mut body_acc = Vec::new();
    let mut truncated = false;
    let mut attempt_state = "completed".to_string();
    let mut failure_stage = String::new();
    let mut error_text = String::new();
    let mut flow_control_releases = 0usize;
    let mut chunk_seq = 0u64;
    let mut total_bytes_seen = 0usize;

    while let Some(chunk_res) = match tokio::time::timeout(io_timeout, recv_body.data()).await {
        Ok(item) => item,
        Err(_) => {
            attempt_state = "incomplete".to_string();
            failure_stage = "timeout".to_string();
            error_text = format!(
                "HTTP/2 stream body read timed out after {total_bytes_seen} bytes"
            );
            if let Some(ref tx) = relay_tx {
                let _ = tx.send(StreamRelayMsg::Reset(Reason::CANCEL));
            }
            None
        }
    } {
        match chunk_res {
            Ok(chunk) => {
                let len = chunk.len();
                total_bytes_seen += len;
                if len > 0 {
                    let _ = recv_body.flow_control().release_capacity(len);
                    flow_control_releases += 1;
                }
                if let Some(ref tx) = relay_tx {
                    let _ = tx.send(StreamRelayMsg::Data(chunk.clone()));
                }
                if body_acc.len() < limits.max_body_bytes {
                    let avail = limits.max_body_bytes - body_acc.len();
                    let take = avail.min(len);
                    body_acc.extend_from_slice(&chunk[..take]);
                    if take < len {
                        truncated = true;
                        attempt_state = "truncated".to_string();
                        failure_stage = "limit".to_string();
                        error_text = format!(
                            "HTTP/2 response body exceeded retention limit ({} bytes); partial transcript saved",
                            limits.max_body_bytes
                        );
                    }
                } else if len > 0 && !truncated {
                    truncated = true;
                    attempt_state = "truncated".to_string();
                    failure_stage = "limit".to_string();
                    error_text = format!(
                        "HTTP/2 response body exceeded retention limit ({} bytes); partial transcript saved",
                        limits.max_body_bytes
                    );
                }

                chunk_seq += 1;
                if let Some(ev_tx) = events {
                    let preview_len = len.min(256);
                    let _ = ev_tx.send(NodeEvent::StreamChunk {
                        exchange_id: exchange_id.to_string(),
                        project_id: project_id.to_string(),
                        seq: chunk_seq,
                        bytes_received: total_bytes_seen,
                        chunk_preview: String::from_utf8_lossy(&chunk[..preview_len]).to_string(),
                        done: false,
                        truncated,
                    });
                }
            }
            Err(e) => {
                let is_goaway = e.is_go_away();
                let is_reset = e.is_reset();
                attempt_state = if body_acc.is_empty() {
                    "failed".to_string()
                } else {
                    "incomplete".to_string()
                };
                failure_stage = if is_goaway {
                    "h2_goaway".to_string()
                } else if is_reset {
                    "h2_reset".to_string()
                } else {
                    "upstream_read".to_string()
                };
                error_text = format!("HTTP/2 stream error: {e}");
                if let Some(ref tx) = relay_tx {
                    let _ = tx.send(StreamRelayMsg::Reset(
                        e.reason().unwrap_or(Reason::INTERNAL_ERROR),
                    ));
                }
                break;
            }
        }
    }

    let mut trailers = Vec::new();
    if failure_stage.is_empty() || truncated {
        if let Ok(Some(tr_map)) = recv_body.trailers().await {
            for (k, v) in &tr_map {
                trailers.push(RawHeader {
                    name: k.as_str().to_string(),
                    value: String::from_utf8_lossy(v.as_bytes()).to_string(),
                });
            }
            if !trailers.is_empty() {
                transforms.push(format!("h2.trailers:{}", trailers.len()));
            }
            if let Some(ref tx) = relay_tx {
                let _ = tx.send(StreamRelayMsg::Trailers(tr_map));
            }
        }
        if let Some(ref tx) = relay_tx {
            let _ = tx.send(StreamRelayMsg::End);
        }
    }

    if flow_control_releases > 0 {
        transforms.push(format!("h2.flow_control_releases:{flow_control_releases}"));
    }
    if chunk_seq > 0 {
        if let Some(ev_tx) = events {
            let _ = ev_tx.send(NodeEvent::StreamChunk {
                exchange_id: exchange_id.to_string(),
                project_id: project_id.to_string(),
                seq: chunk_seq + 1,
                bytes_received: total_bytes_seen,
                chunk_preview: String::new(),
                done: true,
                truncated,
            });
        }
    }

    let reconstructed_raw =
        format_h2_response_reconstructed(status_code, &resp_headers, &body_acc, &trailers);

    H2ResponseResult {
        status_code: Some(status_code),
        headers: resp_headers,
        trailers,
        body: body_acc,
        reconstructed_raw,
        attempt_state,
        failure_stage,
        error_text,
        truncated,
        transforms,
        flow_control_releases,
        stream_id,
    }
}

/// Serve a MITM TLS client connection that negotiated ALPN `h2`, multiplexing concurrent
/// streams independently across either HTTP/2 or HTTP/1.1 upstream legs with live streaming.
pub async fn serve_h2_client_session<S>(
    tls_client: S,
    host: &str,
    port: u16,
    attribution: ActorAttribution,
    ctx: Arc<ProxyContext>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut h2_conn = h2::server::handshake(tls_client)
        .await
        .map_err(|e| format!("HTTP/2 MITM server handshake failed for {host}:{port}: {e}"))?;

    while let Some(stream_res) = h2_conn.accept().await {
        let (req, respond) = match stream_res {
            Ok(pair) => pair,
            Err(e) => {
                debug!("HTTP/2 client connection closed/errored for {host}:{port}: {e}");
                break;
            }
        };

        let ctx_c = Arc::clone(&ctx);
        let host_c = host.to_string();
        let attr_c = attribution.clone();
        tokio::spawn(async move {
            handle_h2_client_stream(req, respond, &host_c, port, attr_c, ctx_c).await;
        });
    }

    Ok(())
}

async fn handle_h2_client_stream(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    host: &str,
    port: u16,
    attribution: ActorAttribution,
    ctx: Arc<ProxyContext>,
) {
    let exchange_id = new_id();
    let project_id = ctx.current_project_id();
    let limits = ctx.current_wire_limits();
    let start = Instant::now();

    let client_stream_id = req.body().stream_id().as_u32();
    let method = req.method().as_str().to_string();
    let scheme = req
        .uri()
        .scheme_str()
        .unwrap_or("https")
        .to_string();
    let authority = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .unwrap_or_else(|| {
            if port == 443 {
                host.to_string()
            } else {
                format!("{host}:{port}")
            }
        });
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (path_and_query.clone(), String::new()),
    };

    let req_headers: Vec<RawHeader> = req
        .headers()
        .iter()
        .map(|(k, v)| RawHeader {
            name: k.as_str().to_string(),
            value: String::from_utf8_lossy(v.as_bytes()).to_string(),
        })
        .collect();

    let mut req_body_stream = req.into_body();
    let mut req_body = Vec::new();
    let mut req_truncated = false;
    while let Some(chunk_res) = req_body_stream.data().await {
        match chunk_res {
            Ok(chunk) => {
                let _ = req_body_stream.flow_control().release_capacity(chunk.len());
                if req_body.len() < limits.max_body_bytes {
                    let take = (limits.max_body_bytes - req_body.len()).min(chunk.len());
                    req_body.extend_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        req_truncated = true;
                    }
                } else if !chunk.is_empty() {
                    req_truncated = true;
                }
            }
            Err(e) => {
                let reconstructed_req = format_h2_request_reconstructed(
                    &method,
                    &scheme,
                    &authority,
                    &path_and_query,
                    &req_headers,
                    &req_body,
                    &[],
                );
                persist_h2_exchange(
                    &ctx,
                    NewExchange {
                        id: exchange_id,
                        project_id,
                        scheme,
                        host: host.to_string(),
                        port,
                        method,
                        path,
                        query,
                        http_version: "HTTP/2".into(),
                        status_code: None,
                        content_type: String::new(),
                        duration_ms: start.elapsed().as_millis() as i64,
                        req_raw: reconstructed_req,
                        resp_raw: Vec::new(),
                        req_original_raw: Vec::new(),
                        resp_original_raw: Vec::new(),
                        interim_responses_raw: Vec::new(),
                        req_headers,
                        resp_headers: Vec::new(),
                        source: TrafficSource::Proxy,
                        attribution,
                        parent_exchange_id: None,
                        in_scope: false,
                        intercepted: false,
                        modified: false,
                        is_websocket: false,
                        tags: vec!["http2".into()],
                        notes: String::new(),
                        error_text: format!("HTTP/2 client stream read failed: {e}"),
                        attempt_state: "failed".into(),
                        failure_stage: if e.is_reset() { "h2_reset" } else { "client_read" }.into(),
                        transforms: vec![
                            "protocol.h2_reconstructed_view".into(),
                            format!("h2.client_stream_id:{client_stream_id}"),
                        ],
                        truncated: req_truncated,
                        created_at_ms: now_ms(),
                    },
                    false,
                );
                return;
            }
        }
    }
    let req_trailers: Vec<RawHeader> = match req_body_stream.trailers().await {
        Ok(Some(tr)) => tr
            .iter()
            .map(|(k, v)| RawHeader {
                name: k.as_str().to_string(),
                value: String::from_utf8_lossy(v.as_bytes()).to_string(),
            })
            .collect(),
        _ => Vec::new(),
    };

    let scope_rules = ctx.store.list_scope_rules(&project_id).unwrap_or_default();
    let in_scope = is_in_scope(&scope_rules, &scheme, host, port, &path, true);

    let mut req_spec = H2RequestSpec {
        method: method.clone(),
        scheme: scheme.clone(),
        authority: authority.clone(),
        path: path_and_query.clone(),
        headers: req_headers.clone(),
        body: req_body.clone(),
    };

    let original_req_reconstructed = format_h2_request_reconstructed(
        &method,
        &scheme,
        &authority,
        &path_and_query,
        &req_headers,
        &req_body,
        &req_trailers,
    );

    let mut transforms = vec![
        "protocol.h2_reconstructed_view".to_string(),
        "h2.client_leg:h2".to_string(),
        format!("h2.client_stream_id:{client_stream_id}"),
    ];
    let mut intercepted = false;
    let mut modified = false;

    // Optional live Intercept on HTTP/2 request
    if ctx.intercept.should_intercept(InterceptKind::HttpRequest, in_scope) {
        intercepted = true;
        match ctx
            .intercept
            .hold(
                &project_id,
                InterceptKind::HttpRequest,
                &scheme,
                host,
                port,
                &method,
                &path,
                original_req_reconstructed.clone(),
                &attribution,
            )
            .await
        {
            InterceptDecision::Forward { raw, modified: m } => {
                if m {
                    modified = true;
                    transforms.push("intercept.request_edit".to_string());
                    if let Ok((edited_spec, _)) = http1_raw_to_h2_spec(&raw, &scheme, &authority) {
                        req_spec = edited_spec;
                    }
                }
            }
            InterceptDecision::Drop => {
                respond.send_reset(Reason::CANCEL);
                persist_h2_exchange(
                    &ctx,
                    NewExchange {
                        id: exchange_id,
                        project_id,
                        scheme,
                        host: host.to_string(),
                        port,
                        method,
                        path,
                        query,
                        http_version: "HTTP/2".into(),
                        status_code: None,
                        content_type: String::new(),
                        duration_ms: start.elapsed().as_millis() as i64,
                        req_raw: original_req_reconstructed,
                        resp_raw: Vec::new(),
                        req_original_raw: Vec::new(),
                        resp_original_raw: Vec::new(),
                        interim_responses_raw: Vec::new(),
                        req_headers,
                        resp_headers: Vec::new(),
                        source: TrafficSource::Intercept,
                        attribution,
                        parent_exchange_id: None,
                        in_scope,
                        intercepted: true,
                        modified,
                        is_websocket: false,
                        tags: vec!["http2".into()],
                        notes: String::new(),
                        error_text: "dropped by intercept".into(),
                        attempt_state: "dropped".into(),
                        failure_stage: "intercept_drop".into(),
                        transforms,
                        truncated: req_truncated,
                        created_at_ms: now_ms(),
                    },
                    false,
                );
                return;
            }
        }
    }

    let final_req_reconstructed = format_h2_request_reconstructed(
        &req_spec.method,
        &req_spec.scheme,
        &req_spec.authority,
        &req_spec.path,
        &req_spec.headers,
        &req_spec.body,
        &req_trailers,
    );

    // Connect upstream using shared PAR-02 routing + ALPN policy
    let routing_cfg = load_project_routing_config(ctx.store.as_ref(), &project_id);
    let mut endpoint = TargetEndpoint::new(host, port, true);
    endpoint.alpn_protocols = if routing_cfg.http_protocol.enable_h2_upstream {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };

    let connected = match connect_target(
        &endpoint,
        &routing_cfg,
        ctx.current_upstream_proxy().as_deref(),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            respond.send_reset(Reason::CONNECT_ERROR);
            persist_h2_exchange(
                &ctx,
                NewExchange {
                    id: exchange_id,
                    project_id,
                    scheme,
                    host: host.to_string(),
                    port,
                    method: req_spec.method,
                    path,
                    query,
                    http_version: "HTTP/2".into(),
                    status_code: None,
                    content_type: String::new(),
                    duration_ms: start.elapsed().as_millis() as i64,
                    req_raw: final_req_reconstructed,
                    resp_raw: Vec::new(),
                    req_original_raw: if modified {
                        original_req_reconstructed
                    } else {
                        Vec::new()
                    },
                    resp_original_raw: Vec::new(),
                    interim_responses_raw: Vec::new(),
                    req_headers: req_spec.headers,
                    resp_headers: Vec::new(),
                    source: if intercepted {
                        TrafficSource::Intercept
                    } else {
                        TrafficSource::Proxy
                    },
                    attribution,
                    parent_exchange_id: None,
                    in_scope,
                    intercepted,
                    modified,
                    is_websocket: false,
                    tags: vec!["http2".into()],
                    notes: String::new(),
                    error_text: err.message,
                    attempt_state: "failed".into(),
                    failure_stage: err.stage.into(),
                    transforms,
                    truncated: req_truncated,
                    created_at_ms: now_ms(),
                },
                false,
            );
            return;
        }
    };
    transforms.extend(connected.transforms);

    let negotiated_h2 = connected.negotiated_alpn.as_deref() == Some("h2");
    let io_timeout = Duration::from_millis(routing_cfg.io_timeout_ms.max(100));

    if negotiated_h2 {
        transforms.push("h2.upstream_leg:h2".to_string());
        let (relay_tx, mut relay_rx) = mpsc::unbounded_channel::<StreamRelayMsg>();

        // Spawn live client writer task so streaming chunks reach the HTTP/2 client BEFORE EOF!
        let writer_task = tokio::spawn(async move {
            let mut send_stream: Option<h2::SendStream<Bytes>> = None;
            while let Some(msg) = relay_rx.recv().await {
                match msg {
                    StreamRelayMsg::Headers {
                        status,
                        headers,
                        end_stream,
                    } => {
                        let mut rb = Response::builder().status(status).version(Version::HTTP_2);
                        for (k, v) in &headers {
                            if !is_h2_forbidden_hop_header(k.as_str()) {
                                rb = rb.header(k, v);
                            }
                        }
                        if let Ok(resp) = rb.body(()) {
                            if let Ok(ss) = respond.send_response(resp, end_stream) {
                                if !end_stream {
                                    send_stream = Some(ss);
                                }
                            }
                        }
                    }
                    StreamRelayMsg::Data(chunk) => {
                        if let Some(ref mut ss) = send_stream {
                            if ss.send_data(chunk, false).is_err() {
                                break;
                            }
                        }
                    }
                    StreamRelayMsg::Trailers(tr) => {
                        if let Some(mut ss) = send_stream.take() {
                            let _ = ss.send_trailers(tr);
                        }
                    }
                    StreamRelayMsg::Reset(reason) => {
                        if let Some(mut ss) = send_stream.take() {
                            ss.send_reset(reason);
                        } else {
                            respond.send_reset(reason);
                        }
                        break;
                    }
                    StreamRelayMsg::End => {
                        if let Some(mut ss) = send_stream.take() {
                            let _ = ss.send_data(Bytes::new(), true);
                        }
                        break;
                    }
                }
            }
        });

        let h2_res = send_h2_over_stream(
            connected.stream,
            &req_spec,
            limits,
            io_timeout,
            Some(&ctx.events),
            &exchange_id,
            &project_id,
            Some(relay_tx),
        )
        .await;
        let _ = writer_task.await;

        for t in h2_res.transforms {
            if !transforms.contains(&t) {
                transforms.push(t);
            }
        }
        let ct = h2_res
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| h.value.clone())
            .unwrap_or_default();
        let is_streaming_ct = ct.to_ascii_lowercase().contains("text/event-stream");

        persist_h2_exchange(
            &ctx,
            NewExchange {
                id: exchange_id,
                project_id,
                scheme,
                host: host.to_string(),
                port,
                method: req_spec.method,
                path,
                query,
                http_version: "HTTP/2".into(),
                status_code: h2_res.status_code,
                content_type: ct,
                duration_ms: start.elapsed().as_millis() as i64,
                req_raw: final_req_reconstructed,
                resp_raw: h2_res.reconstructed_raw,
                req_original_raw: if modified {
                    original_req_reconstructed
                } else {
                    Vec::new()
                },
                resp_original_raw: Vec::new(),
                interim_responses_raw: Vec::new(),
                req_headers: req_spec.headers,
                resp_headers: h2_res.headers,
                source: if intercepted {
                    TrafficSource::Intercept
                } else {
                    TrafficSource::Proxy
                },
                attribution,
                parent_exchange_id: None,
                in_scope,
                intercepted,
                modified,
                is_websocket: false,
                tags: vec!["http2".into()],
                notes: String::new(),
                error_text: h2_res.error_text,
                attempt_state: h2_res.attempt_state,
                failure_stage: h2_res.failure_stage,
                transforms,
                truncated: h2_res.truncated || req_truncated,
                created_at_ms: now_ms(),
            },
            !is_streaming_ct,
        );
    } else {
        // Upstream negotiated HTTP/1.1 while client is HTTP/2
        if !routing_cfg.http_protocol.allow_downgrade {
            respond.send_reset(Reason::REFUSED_STREAM);
            transforms.push("h2.downgrade_refused".to_string());
            persist_h2_exchange(
                &ctx,
                NewExchange {
                    id: exchange_id,
                    project_id,
                    scheme,
                    host: host.to_string(),
                    port,
                    method: req_spec.method,
                    path,
                    query,
                    http_version: "HTTP/2".into(),
                    status_code: None,
                    content_type: String::new(),
                    duration_ms: start.elapsed().as_millis() as i64,
                    req_raw: final_req_reconstructed,
                    resp_raw: Vec::new(),
                    req_original_raw: Vec::new(),
                    resp_original_raw: Vec::new(),
                    interim_responses_raw: Vec::new(),
                    req_headers: req_spec.headers,
                    resp_headers: Vec::new(),
                    source: TrafficSource::Proxy,
                    attribution,
                    parent_exchange_id: None,
                    in_scope,
                    intercepted,
                    modified,
                    is_websocket: false,
                    tags: vec!["http2".into()],
                    notes: String::new(),
                    error_text: "HTTP/2 downgrade to HTTP/1.1 disallowed by project protocol policy"
                        .into(),
                    attempt_state: "failed".into(),
                    failure_stage: "protocol_policy".into(),
                    transforms,
                    truncated: req_truncated,
                    created_at_ms: now_ms(),
                },
                false,
            );
            return;
        }

        // Translate H2 client request -> HTTP/1.1 upstream leg with explicit visible downgrade tag
        transforms.push("h2.upstream_leg:http/1.1".to_string());
        transforms.push("h2.downgrade:h2->http/1.1".to_string());
        let mut h1_req = Vec::with_capacity(256 + req_spec.body.len());
        h1_req.extend_from_slice(
            format!("{} {} HTTP/1.1\r\n", req_spec.method, req_spec.path).as_bytes(),
        );
        h1_req.extend_from_slice(format!("Host: {}\r\n", req_spec.authority).as_bytes());
        let mut has_cl = false;
        for h in &req_spec.headers {
            if h.name.eq_ignore_ascii_case("content-length") {
                has_cl = true;
            }
            h1_req.extend_from_slice(format!("{}: {}\r\n", h.name, h.value).as_bytes());
        }
        if !has_cl && !req_spec.body.is_empty() {
            h1_req.extend_from_slice(format!("Content-Length: {}\r\n", req_spec.body.len()).as_bytes());
        }
        h1_req.extend_from_slice(b"Connection: close\r\n\r\n");
        h1_req.extend_from_slice(&req_spec.body);

        let mut upstream = connected.stream;
        if let Err(e) = upstream.write_all(&h1_req).await {
            respond.send_reset(Reason::INTERNAL_ERROR);
            persist_h2_exchange(
                &ctx,
                NewExchange {
                    id: exchange_id,
                    project_id,
                    scheme,
                    host: host.to_string(),
                    port,
                    method: req_spec.method,
                    path,
                    query,
                    http_version: "HTTP/2".into(),
                    status_code: None,
                    content_type: String::new(),
                    duration_ms: start.elapsed().as_millis() as i64,
                    req_raw: final_req_reconstructed,
                    resp_raw: Vec::new(),
                    req_original_raw: Vec::new(),
                    resp_original_raw: Vec::new(),
                    interim_responses_raw: Vec::new(),
                    req_headers: req_spec.headers,
                    resp_headers: Vec::new(),
                    source: TrafficSource::Proxy,
                    attribution,
                    parent_exchange_id: None,
                    in_scope,
                    intercepted,
                    modified,
                    is_websocket: false,
                    tags: vec!["http2".into()],
                    notes: String::new(),
                    error_text: format!("HTTP/1.1 upstream write failed: {e}"),
                    attempt_state: "failed".into(),
                    failure_stage: "upstream_write".into(),
                    transforms,
                    truncated: req_truncated,
                    created_at_ms: now_ms(),
                },
                false,
            );
            return;
        }
        let _ = upstream.flush().await;

        let mut up_leftover = Vec::new();
        let read_res = tokio::time::timeout(
            io_timeout,
            read_raw_http_response_detailed(&mut upstream, &mut up_leftover, &req_spec.method, limits),
        )
        .await;
        match read_res {
            Ok(Ok(msg)) => {
                let parsed_resp = parse_raw_response(&msg.raw).ok();
                let status = parsed_resp.as_ref().map(|r| r.status_code).unwrap_or(502);
                let resp_headers = parsed_resp
                    .as_ref()
                    .map(|r| r.headers.clone())
                    .unwrap_or_default();
                let body_offset = find_header_end(&msg.raw).map(|(_, o, _)| o).unwrap_or(msg.raw.len());
                let body_bytes = if parsed_resp
                    .as_ref()
                    .map(|r| {
                        r.headers.iter().any(|h| {
                            h.name.eq_ignore_ascii_case("transfer-encoding")
                                && h.value.to_ascii_lowercase().contains("chunked")
                        })
                    })
                    .unwrap_or(false)
                {
                    decoded_body_view_bounded(&msg.raw, &resp_headers, body_offset, DEFAULT_MAX_DECODED_BYTES).bytes
                } else {
                    msg.raw[body_offset..].to_vec()
                };

                let mut rb = Response::builder()
                    .status(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY))
                    .version(Version::HTTP_2);
                for h in &resp_headers {
                    if is_h2_forbidden_hop_header(&h.name) {
                        continue;
                    }
                    if let (Ok(hn), Ok(hv)) = (
                        HeaderName::from_bytes(h.name.to_ascii_lowercase().as_bytes()),
                        HeaderValue::from_str(&h.value),
                    ) {
                        rb = rb.header(hn, hv);
                    }
                }
                if let Ok(resp) = rb.body(()) {
                    if let Ok(mut ss) = respond.send_response(resp, body_bytes.is_empty()) {
                        if !body_bytes.is_empty() {
                            let _ = ss.send_data(Bytes::copy_from_slice(&body_bytes), true);
                        }
                    }
                }
                let ct = resp_headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                    .map(|h| h.value.clone())
                    .unwrap_or_default();
                persist_h2_exchange(
                    &ctx,
                    NewExchange {
                        id: exchange_id,
                        project_id,
                        scheme,
                        host: host.to_string(),
                        port,
                        method: req_spec.method,
                        path,
                        query,
                        http_version: "HTTP/2".into(),
                        status_code: Some(status),
                        content_type: ct,
                        duration_ms: start.elapsed().as_millis() as i64,
                        req_raw: final_req_reconstructed,
                        resp_raw: msg.raw,
                        req_original_raw: Vec::new(),
                        resp_original_raw: Vec::new(),
                        interim_responses_raw: msg.interim_raw,
                        req_headers: req_spec.headers,
                        resp_headers,
                        source: TrafficSource::Proxy,
                        attribution,
                        parent_exchange_id: None,
                        in_scope,
                        intercepted,
                        modified,
                        is_websocket: false,
                        tags: vec!["http2".into(), "h2-downgrade".into()],
                        notes: String::new(),
                        error_text: msg.completeness.describe(),
                        attempt_state: msg.completeness.attempt_state().into(),
                        failure_stage: msg.completeness.failure_stage().into(),
                        transforms,
                        truncated: msg.completeness.is_truncated() || req_truncated,
                        created_at_ms: now_ms(),
                    },
                    true,
                );
            }
            Ok(Err(e)) => {
                respond.send_reset(Reason::INTERNAL_ERROR);
                persist_h2_exchange(
                    &ctx,
                    NewExchange {
                        id: exchange_id,
                        project_id,
                        scheme,
                        host: host.to_string(),
                        port,
                        method: req_spec.method,
                        path,
                        query,
                        http_version: "HTTP/2".into(),
                        status_code: None,
                        content_type: String::new(),
                        duration_ms: start.elapsed().as_millis() as i64,
                        req_raw: final_req_reconstructed,
                        resp_raw: up_leftover,
                        req_original_raw: Vec::new(),
                        resp_original_raw: Vec::new(),
                        interim_responses_raw: Vec::new(),
                        req_headers: req_spec.headers,
                        resp_headers: Vec::new(),
                        source: TrafficSource::Proxy,
                        attribution,
                        parent_exchange_id: None,
                        in_scope,
                        intercepted,
                        modified,
                        is_websocket: false,
                        tags: vec!["http2".into()],
                        notes: String::new(),
                        error_text: format!("HTTP/1.1 upstream read failed: {e}"),
                        attempt_state: "failed".into(),
                        failure_stage: "upstream_read".into(),
                        transforms,
                        truncated: req_truncated,
                        created_at_ms: now_ms(),
                    },
                    false,
                );
            }
            Err(_) => {
                respond.send_reset(Reason::CANCEL);
                persist_h2_exchange(
                    &ctx,
                    NewExchange {
                        id: exchange_id,
                        project_id,
                        scheme,
                        host: host.to_string(),
                        port,
                        method: req_spec.method,
                        path,
                        query,
                        http_version: "HTTP/2".into(),
                        status_code: None,
                        content_type: String::new(),
                        duration_ms: start.elapsed().as_millis() as i64,
                        req_raw: final_req_reconstructed,
                        resp_raw: up_leftover,
                        req_original_raw: Vec::new(),
                        resp_original_raw: Vec::new(),
                        interim_responses_raw: Vec::new(),
                        req_headers: req_spec.headers,
                        resp_headers: Vec::new(),
                        source: TrafficSource::Proxy,
                        attribution,
                        parent_exchange_id: None,
                        in_scope,
                        intercepted,
                        modified,
                        is_websocket: false,
                        tags: vec!["http2".into()],
                        notes: String::new(),
                        error_text: "HTTP/1.1 upstream read timed out".into(),
                        attempt_state: "failed".into(),
                        failure_stage: "timeout".into(),
                        transforms,
                        truncated: req_truncated,
                        created_at_ms: now_ms(),
                    },
                    false,
                );
            }
        }
    }
}

fn persist_h2_exchange(ctx: &Arc<ProxyContext>, new_ex: NewExchange, run_passive: bool) {
    let pid = new_ex.project_id.clone();
    let eid = new_ex.id.clone();
    let tid = new_ex.attribution.task_id.clone();
    let has_resp = !new_ex.resp_raw.is_empty();
    if let Ok(summary) = ctx.store.insert_exchange(&new_ex) {
        let _ = ctx.events.send(NodeEvent::ExchangeRecorded(summary));
        if run_passive && has_resp {
            let store_c = Arc::clone(&ctx.store);
            let events_c = ctx.events.clone();
            tokio::spawn(async move {
                run_passive_checks(store_c, events_c, &pid, &eid, tid);
            });
        }
    }
}

// --- Raw HTTP/2 Frame Research Mode (zero hidden header/pseudoheader normalization!) ---

fn encode_hpack_int(buf: &mut BytesMut, prefix_bits: u8, first_byte_mask: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        buf.put_u8(first_byte_mask | (val as u8));
    } else {
        buf.put_u8(first_byte_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            buf.put_u8(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        buf.put_u8(val as u8);
    }
}

/// Encode raw `(name, value)` pairs verbatim as RFC 7541 Literal Header Field without Indexing
/// (`0x00`), allowing deliberate duplicate pseudoheaders, unusual casing, or frame experiments
/// without any HTTP/1 or high-level library normalization.
pub fn encode_raw_hpack_block(headers: &[(String, String)]) -> Bytes {
    let mut buf = BytesMut::new();
    for (name, val) in headers {
        // Literal Header Field without Indexing - New Name (0000 0000)
        buf.put_u8(0x00);
        let nb = name.as_bytes();
        encode_hpack_int(&mut buf, 7, 0x00, nb.len());
        buf.extend_from_slice(nb);
        let vb = val.as_bytes();
        encode_hpack_int(&mut buf, 7, 0x00, vb.len());
        buf.extend_from_slice(vb);
    }
    buf.freeze()
}

fn encode_h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub struct RawH2ResearchOutcome {
    pub sent_frames_raw: Vec<u8>,
    pub received_frames_raw: Vec<u8>,
    pub frame_log: Vec<String>,
    pub attempt_state: String,
    pub failure_stage: String,
    pub error_text: String,
}

/// Send raw RFC 9113 HTTP/2 frames directly on `stream` without `h2`/`http` header validation,
/// capturing exact peer frames (`HEADERS`, `DATA`, `RST_STREAM`, `GOAWAY`, `SETTINGS`, `WINDOW_UPDATE`).
pub async fn send_raw_h2_research_frames(
    mut stream: BoxedStream,
    raw_headers: &[(String, String)],
    body: &[u8],
    io_timeout: Duration,
    max_capture_bytes: usize,
) -> RawH2ResearchOutcome {
    let mut sent = Vec::new();
    sent.extend_from_slice(H2_CLIENT_PREFACE);
    // Client empty SETTINGS frame (type=0x04, flags=0, stream=0)
    sent.extend_from_slice(&encode_h2_frame(0x04, 0x00, 0, &[]));
    // HEADERS frame on stream 1 (type=0x01, END_HEADERS=0x04, optional END_STREAM=0x01)
    let hpack_block = encode_raw_hpack_block(raw_headers);
    let hdr_flags = if body.is_empty() { 0x05 } else { 0x04 };
    sent.extend_from_slice(&encode_h2_frame(0x01, hdr_flags, 1, &hpack_block));
    if !body.is_empty() {
        sent.extend_from_slice(&encode_h2_frame(0x00, 0x01, 1, body));
    }

    if let Err(e) = tokio::time::timeout(io_timeout, async {
        stream.write_all(&sent).await?;
        stream.flush().await
    })
    .await
    {
        return RawH2ResearchOutcome {
            sent_frames_raw: sent,
            received_frames_raw: Vec::new(),
            frame_log: vec!["client_write_timeout".into()],
            attempt_state: "failed".into(),
            failure_stage: "timeout".into(),
            error_text: format!("raw H2 write timed out: {e}"),
        };
    }

    let mut received = Vec::new();
    let mut frame_log = Vec::new();
    let mut attempt_state = "completed".to_string();
    let mut failure_stage = String::new();
    let mut error_text = String::new();

    for _ in 0..64 {
        let mut hdr = [0u8; 9];
        match tokio::time::timeout(io_timeout, stream.read_exact(&mut hdr)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => break,
            Err(_) => {
                if frame_log.is_empty() {
                    attempt_state = "failed".into();
                    failure_stage = "timeout".into();
                    error_text = "raw H2 response timed out".into();
                }
                break;
            }
        }
        let plen = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
        let ftype = hdr[3];
        let flags = hdr[4];
        let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
        if plen > max_capture_bytes {
            attempt_state = "truncated".into();
            failure_stage = "limit".into();
            error_text = format!("raw H2 frame payload ({plen} B) exceeds limit");
            break;
        }
        let mut payload = vec![0u8; plen];
        if plen > 0 {
            if tokio::time::timeout(io_timeout, stream.read_exact(&mut payload))
                .await
                .map(|r| r.is_err())
                .unwrap_or(true)
            {
                attempt_state = "incomplete".into();
                failure_stage = "eof".into();
                break;
            }
        }
        if received.len() + 9 + plen <= max_capture_bytes {
            received.extend_from_slice(&hdr);
            received.extend_from_slice(&payload);
        }

        match ftype {
            0x04 => {
                frame_log.push(format!("SETTINGS(flags=0x{flags:02x}, len={plen})"));
                if (flags & 0x01) == 0 {
                    // Send SETTINGS ACK
                    let ack = encode_h2_frame(0x04, 0x01, 0, &[]);
                    let _ = stream.write_all(&ack).await;
                    let _ = stream.flush().await;
                }
            }
            0x03 => {
                let code = if payload.len() >= 4 {
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                } else {
                    0
                };
                frame_log.push(format!("RST_STREAM(stream={sid}, error_code={code})"));
                attempt_state = "failed".into();
                failure_stage = "h2_reset".into();
                error_text = format!("peer sent RST_STREAM(stream={sid}, error_code={code})");
                break;
            }
            0x07 => {
                let (last_sid, code) = if payload.len() >= 8 {
                    (
                        u32::from_be_bytes([
                            payload[0] & 0x7f,
                            payload[1],
                            payload[2],
                            payload[3],
                        ]),
                        u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
                    )
                } else {
                    (0, 0)
                };
                frame_log.push(format!(
                    "GOAWAY(last_stream={last_sid}, error_code={code})"
                ));
                attempt_state = "failed".into();
                failure_stage = "h2_goaway".into();
                error_text = format!("peer sent GOAWAY(last_stream={last_sid}, error_code={code})");
                break;
            }
            0x01 => {
                frame_log.push(format!(
                    "HEADERS(stream={sid}, flags=0x{flags:02x}, len={plen})"
                ));
                if (flags & 0x01) != 0 {
                    break;
                }
            }
            0x00 => {
                frame_log.push(format!(
                    "DATA(stream={sid}, flags=0x{flags:02x}, len={plen})"
                ));
                if (flags & 0x01) != 0 {
                    break;
                }
            }
            0x08 => {
                frame_log.push(format!("WINDOW_UPDATE(stream={sid}, len={plen})"));
            }
            other => {
                frame_log.push(format!(
                    "FRAME(type=0x{other:02x}, stream={sid}, flags=0x{flags:02x}, len={plen})"
                ));
            }
        }
    }

    RawH2ResearchOutcome {
        sent_frames_raw: sent,
        received_frames_raw: received,
        frame_log,
        attempt_state,
        failure_stage,
        error_text,
    }
}
