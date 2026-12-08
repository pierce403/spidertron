use crate::events::NodeEvent;
use crate::h2_transport::{
    format_h2_request_reconstructed, http1_raw_to_h2_spec, send_h2_over_stream,
    send_raw_h2_research_frames,
};
use crate::scanner::run_passive_checks;
use crate::transport::{connect_target, load_project_routing_config, TargetEndpoint};
use crate::wire::{
    read_raw_http_response_detailed, WireCompleteness, WireMessageRead, WireReadLimits,
};
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, TrafficSource};
use spidertron_core::http::{
    header_value, parse_raw_request, parse_raw_response, recalculate_content_length_with_trace,
    RawHeader,
};
use spidertron_core::routing::{ProtocolOverride, RoutingConfig};
use spidertron_core::scope::is_in_scope;
use spidertron_store::{ExchangeSummary, NewExchange, ProjectStore};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::broadcast;
use tracing::warn;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayRequestParams {
    pub project_id: String,
    pub target_host: String,
    pub target_port: u16,
    pub use_tls: bool,
    pub raw_request: Vec<u8>,
    pub auto_content_length: bool,
    pub source: TrafficSource,
    pub attribution: ActorAttribution,
    pub parent_exchange_id: Option<String>,
    pub run_passive: bool,
    /// Optional per-request connect IP overriding DNS / project DNS overrides (distinct from Host/SNI).
    #[serde(default)]
    pub connect_ip: Option<String>,
    /// Optional per-request TLS SNI overriding `target_host` (distinct from Host/connect IP).
    #[serde(default)]
    pub sni_override: Option<String>,
    /// Explicit HTTP transport protocol choice (`auto`, `http1`, `http2`, `h2c`, `http2_no_alpn`).
    #[serde(default)]
    pub protocol: ProtocolOverride,
    /// Optional raw HTTP/2 header/pseudoheader pairs sent directly as RFC 7541/9113 frames
    /// (research mode: preserves duplicates, ordering, and unusual pseudoheaders without normalization).
    #[serde(default)]
    pub raw_h2_headers: Option<Vec<(String, String)>>,
    /// Optional named session/identity profile ID (`SessionWorkspace`) for isolated cookies,
    /// environments, pre/post macros, and single-flight recovery.
    #[serde(default)]
    pub session_id: Option<String>,
    /// Field/header/cookie names protected from session overwrite (e.g. active fuzz insertion points).
    #[serde(default)]
    pub protected_fields: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ReplaySendOutcome {
    pub exchange: ExchangeSummary,
    pub raw_request: Vec<u8>,
    pub raw_response: Vec<u8>,
    pub interim_responses: Vec<Vec<u8>>,
    pub error_text: String,
}

struct TransmitOutcome {
    req_bytes_stored: Vec<u8>,
    resp_bytes: Vec<u8>,
    interim_raw: Vec<Vec<u8>>,
    http_version: String,
    status_code: Option<u16>,
    resp_headers: Vec<RawHeader>,
    attempt_state: String,
    failure_stage: String,
    truncated: bool,
    error_text: String,
    transforms: Vec<String>,
}

/// Send raw HTTP wire bytes through Spidertron's shared PAR-02/PAR-03 transport/routing engine
/// (honoring HTTP/1.1, HTTP/2 ALPN, h2c, deliberate H2-without-ALPN, raw H2 research frames,
/// direct/HTTP CONNECT/HTTPS-proxy/SOCKS5 routes, DNS overrides, explicit connect IP/Host/SNI,
/// TLS verification, host-scoped mTLS, and deadlines) without high-level client normalization,
/// and persist EVERY attempt into `store`.
pub async fn send_raw_request(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    params: ReplayRequestParams,
) -> ReplaySendOutcome {
    send_raw_request_with_limits(store, events, params, WireReadLimits::default()).await
}

pub async fn send_raw_request_with_limits(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    params: ReplayRequestParams,
    limits: WireReadLimits,
) -> ReplaySendOutcome {
    if params
        .session_id
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
    {
        return Box::pin(crate::sessions::execute_session_request(
            store, events, params, limits,
        ))
        .await;
    }
    send_raw_request_direct(store, events, params, limits, Vec::new()).await
}

pub(crate) async fn send_raw_request_direct(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    params: ReplayRequestParams,
    limits: WireReadLimits,
    extra_transforms: Vec<String>,
) -> ReplaySendOutcome {
    let exchange_id = new_id();
    let mut transforms = extra_transforms;
    let (req_bytes, cl_changed) = if params.auto_content_length && params.raw_h2_headers.is_none() {
        recalculate_content_length_with_trace(&params.raw_request)
    } else {
        (params.raw_request.clone(), false)
    };
    if cl_changed {
        transforms.push("http.recalculate_content_length".to_string());
    }
    let req_original_raw = if req_bytes != params.raw_request {
        params.raw_request.clone()
    } else {
        Vec::new()
    };

    let parsed_req = parse_raw_request(&req_bytes).ok();
    let method = params
        .raw_h2_headers
        .as_ref()
        .and_then(|hdrs| {
            hdrs.iter()
                .find(|(k, _)| k == ":method")
                .map(|(_, v)| v.clone())
        })
        .or_else(|| parsed_req.as_ref().map(|p| p.method.clone()))
        .unwrap_or_else(|| "RAW".into());
    let path_full = params
        .raw_h2_headers
        .as_ref()
        .and_then(|hdrs| {
            hdrs.iter()
                .find(|(k, _)| k == ":path")
                .map(|(_, v)| v.clone())
        })
        .unwrap_or_else(|| {
            parsed_req
                .as_ref()
                .map(|p| {
                    if p.query.is_empty() {
                        p.path.clone()
                    } else {
                        format!("{}?{}", p.path, p.query)
                    }
                })
                .unwrap_or_else(|| "/".into())
        });
    let (path, query) = match path_full.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (path_full, String::new()),
    };
    let req_headers = if let Some(ref rh) = params.raw_h2_headers {
        rh.iter()
            .map(|(k, v)| RawHeader {
                name: k.clone(),
                value: v.clone(),
            })
            .collect()
    } else {
        parsed_req
            .as_ref()
            .map(|p| p.headers.clone())
            .unwrap_or_default()
    };

    let effective_use_tls = match params.protocol {
        ProtocolOverride::H2c => false,
        _ => params.use_tls,
    };
    let scheme = if effective_use_tls { "https" } else { "http" }.to_string();
    let scope_rules = store.list_scope_rules(&params.project_id).unwrap_or_default();
    let in_scope = is_in_scope(
        &scope_rules,
        &scheme,
        &params.target_host,
        params.target_port,
        &path,
        true,
    );

    let routing_cfg = load_project_routing_config(store.as_ref(), &params.project_id);
    let fallback_upstream = store
        .get_meta("node_fallback_upstream_proxy")
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());

    let mut endpoint = TargetEndpoint::new(&params.target_host, params.target_port, effective_use_tls);
    endpoint.connect_ip_override = params.connect_ip.clone();
    endpoint.sni_override = params.sni_override.clone();
    endpoint.alpn_protocols = match params.protocol {
        ProtocolOverride::Http1 => vec![b"http/1.1".to_vec()],
        ProtocolOverride::Http2 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ProtocolOverride::Http2NoAlpn => Vec::new(),
        ProtocolOverride::H2c => Vec::new(),
        ProtocolOverride::Auto => {
            if effective_use_tls && routing_cfg.http_protocol.enable_h2_upstream {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            } else {
                vec![b"http/1.1".to_vec()]
            }
        }
    };

    let start = Instant::now();
    // Every request the node originates passes here, so this is where a confined agent stops:
    // the attempt is recorded like any other failure and nothing reaches the network.
    let refusal = crate::agent_scope::agent_scope_violation(
        store.as_ref(), &params.project_id, &params.attribution,
        &scheme, &params.target_host, params.target_port, &path,
    )
    .or_else(|| {
        // A connect address of the agent's choosing would make the named host meaningless.
        (params.connect_ip.is_some()
            && params.attribution.actor_kind == spidertron_core::attribution::ActorKind::Agent
            && crate::agent_scope::agent_scope_enforced(store.as_ref(), &params.project_id))
        .then(|| "agent scope enforcement: a confined agent cannot choose the connect address".to_string())
    });
    let tx_out = if let Some(reason) = refusal {
        TransmitOutcome {
            req_bytes_stored: req_bytes.clone(),
            resp_bytes: Vec::new(),
            interim_raw: Vec::new(),
            http_version: "HTTP/1.1".into(),
            status_code: None,
            resp_headers: Vec::new(),
            attempt_state: "failed".into(),
            failure_stage: crate::agent_scope::AGENT_SCOPE_STAGE.into(),
            truncated: false,
            error_text: reason,
            transforms: Vec::new(),
        }
    } else {
        transmit_dispatch(
            &endpoint,
            &routing_cfg,
            fallback_upstream.as_deref(),
            &req_bytes,
            &method,
            &scheme,
            params.protocol,
            params.raw_h2_headers.as_deref(),
            limits,
            &events,
            &exchange_id,
            &params.project_id,
        )
        .await
    };
    let duration_ms = start.elapsed().as_millis() as i64;
    transforms.extend(tx_out.transforms);

    let content_type = header_value(&tx_out.resp_headers, "content-type")
        .unwrap_or("")
        .to_string();

    let created_at_ms = now_ms();
    let new_ex = NewExchange {
        id: exchange_id.clone(),
        project_id: params.project_id.clone(),
        scheme: scheme.clone(),
        host: params.target_host.clone(),
        port: params.target_port,
        method: method.clone(),
        path: path.clone(),
        query: query.clone(),
        http_version: tx_out.http_version.clone(),
        status_code: tx_out.status_code,
        content_type: content_type.clone(),
        duration_ms,
        req_raw: tx_out.req_bytes_stored.clone(),
        resp_raw: tx_out.resp_bytes.clone(),
        req_original_raw,
        resp_original_raw: Vec::new(),
        interim_responses_raw: tx_out.interim_raw.clone(),
        req_headers,
        resp_headers: tx_out.resp_headers,
        source: params.source.clone(),
        attribution: params.attribution.clone(),
        parent_exchange_id: params.parent_exchange_id.clone(),
        in_scope,
        intercepted: false,
        modified: cl_changed,
        is_websocket: false,
        tags: if tx_out.http_version == "HTTP/2" {
            vec!["http2".to_string()]
        } else {
            vec![]
        },
        notes: String::new(),
        error_text: tx_out.error_text.clone(),
        attempt_state: tx_out.attempt_state.clone(),
        failure_stage: tx_out.failure_stage.clone(),
        transforms: transforms.clone(),
        truncated: tx_out.truncated,
        created_at_ms,
    };

    let (summary, final_error_text) = match store.insert_exchange(&new_ex) {
        Ok(s) => {
            let _ = events.send(NodeEvent::ExchangeRecorded(s.clone()));
            if params.run_passive && !tx_out.resp_bytes.is_empty() {
                let store_c = Arc::clone(&store);
                let events_c = events.clone();
                let pid = params.project_id.clone();
                let eid = exchange_id;
                let task_id = params.attribution.task_id.clone();
                tokio::spawn(async move {
                    run_passive_checks(store_c, events_c, &pid, &eid, task_id);
                });
            }
            (s, tx_out.error_text)
        }
        Err(store_err) => {
            warn!("failed to persist replay exchange {exchange_id}: {store_err}");
            let combined_err = if tx_out.error_text.is_empty() {
                format!("storage persist failed: {store_err}")
            } else {
                format!("{}; storage persist failed: {store_err}", tx_out.error_text)
            };
            let fallback = ExchangeSummary {
                id: exchange_id,
                project_id: params.project_id,
                sequence_num: 0,
                scheme,
                host: params.target_host,
                port: params.target_port,
                method,
                path,
                query,
                http_version: tx_out.http_version,
                status_code: tx_out.status_code,
                content_type,
                req_len: tx_out.req_bytes_stored.len() as i64,
                resp_len: tx_out.resp_bytes.len() as i64,
                duration_ms,
                source: params.source,
                actor_name: params.attribution.actor_name,
                actor_kind: params.attribution.actor_kind,
                attribution_basis: params.attribution.basis,
                task_id: params.attribution.task_id,
                parent_exchange_id: params.parent_exchange_id,
                in_scope,
                intercepted: false,
                modified: cl_changed,
                is_websocket: false,
                tags: vec![],
                notes: String::new(),
                error_text: combined_err.clone(),
                attempt_state: "failed".to_string(),
                failure_stage: "storage".to_string(),
                transforms,
                truncated: tx_out.truncated,
                created_at_ms,
            };
            (fallback, combined_err)
        }
    };

    ReplaySendOutcome {
        exchange: summary,
        raw_request: tx_out.req_bytes_stored,
        raw_response: tx_out.resp_bytes,
        interim_responses: tx_out.interim_raw,
        error_text: final_error_text,
    }
}

#[allow(clippy::too_many_arguments)]
async fn transmit_dispatch(
    endpoint: &TargetEndpoint,
    routing: &RoutingConfig,
    fallback_upstream: Option<&str>,
    req_bytes: &[u8],
    method: &str,
    scheme: &str,
    protocol: ProtocolOverride,
    raw_h2_headers: Option<&[(String, String)]>,
    limits: WireReadLimits,
    events: &broadcast::Sender<NodeEvent>,
    exchange_id: &str,
    project_id: &str,
) -> TransmitOutcome {
    let mut connected = match connect_target(endpoint, routing, fallback_upstream).await {
        Ok(c) => c,
        Err(e) => {
            return TransmitOutcome {
                req_bytes_stored: req_bytes.to_vec(),
                resp_bytes: Vec::new(),
                interim_raw: Vec::new(),
                http_version: if matches!(
                    protocol,
                    ProtocolOverride::Http2 | ProtocolOverride::H2c | ProtocolOverride::Http2NoAlpn
                ) {
                    "HTTP/2".into()
                } else {
                    "HTTP/1.1".into()
                },
                status_code: None,
                resp_headers: Vec::new(),
                attempt_state: "failed".into(),
                failure_stage: e.stage.into(),
                truncated: false,
                error_text: e.message,
                transforms: Vec::new(),
            };
        }
    };

    let io_timeout = Duration::from_millis(routing.io_timeout_ms.max(100));
    let mut transforms = connected.transforms;

    // Raw HTTP/2 Frame Research Mode (explicitly bypasses HTTP/1 text and library header normalization)
    if let Some(raw_hdrs) = raw_h2_headers {
        transforms.push("h2.raw_frame_research_mode".to_string());
        if protocol == ProtocolOverride::Http2NoAlpn {
            transforms.push("h2.no_alpn_attempt".to_string());
        } else if protocol == ProtocolOverride::H2c {
            transforms.push("h2.h2c_prior_knowledge".to_string());
        }
        let outcome = send_raw_h2_research_frames(
            connected.stream,
            raw_hdrs,
            req_bytes,
            io_timeout,
            limits.max_body_bytes,
        )
        .await;
        for f in outcome.frame_log {
            transforms.push(format!("h2.frame:{f}"));
        }
        return TransmitOutcome {
            req_bytes_stored: outcome.sent_frames_raw,
            resp_bytes: outcome.received_frames_raw,
            interim_raw: Vec::new(),
            http_version: "HTTP/2".into(),
            status_code: None,
            resp_headers: Vec::new(),
            attempt_state: outcome.attempt_state,
            failure_stage: outcome.failure_stage,
            truncated: false,
            error_text: outcome.error_text,
            transforms,
        };
    }

    let negotiated_h2 = connected.negotiated_alpn.as_deref() == Some("h2");
    let use_h2 = match protocol {
        ProtocolOverride::Http1 => false,
        ProtocolOverride::H2c => {
            transforms.push("h2.h2c_prior_knowledge".to_string());
            true
        }
        ProtocolOverride::Http2NoAlpn => {
            transforms.push("h2.no_alpn_attempt".to_string());
            true
        }
        ProtocolOverride::Http2 => {
            if negotiated_h2 {
                true
            } else if !routing.http_protocol.allow_downgrade {
                return TransmitOutcome {
                    req_bytes_stored: req_bytes.to_vec(),
                    resp_bytes: Vec::new(),
                    interim_raw: Vec::new(),
                    http_version: "HTTP/2".into(),
                    status_code: None,
                    resp_headers: Vec::new(),
                    attempt_state: "failed".into(),
                    failure_stage: "protocol_policy".into(),
                    truncated: false,
                    error_text: format!(
                        "peer negotiated ALPN {:?} instead of h2 and allow_downgrade=false",
                        connected.negotiated_alpn
                    ),
                    transforms,
                };
            } else {
                transforms.push("h2.downgrade:h2->http/1.1".to_string());
                false
            }
        }
        ProtocolOverride::Auto => negotiated_h2,
    };

    if use_h2 {
        let authority = if (endpoint.use_tls && endpoint.port == 443)
            || (!endpoint.use_tls && endpoint.port == 80)
        {
            endpoint.host.clone()
        } else {
            format!("{}:{}", endpoint.host, endpoint.port)
        };
        let (h2_spec, h2_tr) = match http1_raw_to_h2_spec(req_bytes, scheme, &authority) {
            Ok(pair) => pair,
            Err(e) => {
                return TransmitOutcome {
                    req_bytes_stored: req_bytes.to_vec(),
                    resp_bytes: Vec::new(),
                    interim_raw: Vec::new(),
                    http_version: "HTTP/2".into(),
                    status_code: None,
                    resp_headers: Vec::new(),
                    attempt_state: "failed".into(),
                    failure_stage: "h2_framing".into(),
                    truncated: false,
                    error_text: e,
                    transforms,
                };
            }
        };
        transforms.extend(h2_tr);
        let req_stored = format_h2_request_reconstructed(
            &h2_spec.method,
            &h2_spec.scheme,
            &h2_spec.authority,
            &h2_spec.path,
            &h2_spec.headers,
            &h2_spec.body,
            &[],
        );

        let h2_res = send_h2_over_stream(
            connected.stream,
            &h2_spec,
            limits,
            io_timeout,
            Some(events),
            exchange_id,
            project_id,
            None,
        )
        .await;
        transforms.extend(h2_res.transforms);
        return TransmitOutcome {
            req_bytes_stored: req_stored,
            resp_bytes: h2_res.reconstructed_raw,
            interim_raw: Vec::new(),
            http_version: "HTTP/2".into(),
            status_code: h2_res.status_code,
            resp_headers: h2_res.headers,
            attempt_state: h2_res.attempt_state,
            failure_stage: h2_res.failure_stage,
            truncated: h2_res.truncated,
            error_text: h2_res.error_text,
            transforms,
        };
    }

    // Standard raw HTTP/1.1 wire send
    let write_res = tokio::time::timeout(io_timeout, async {
        connected.stream.write_all(req_bytes).await?;
        connected.stream.flush().await
    })
    .await;

    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            return TransmitOutcome {
                req_bytes_stored: req_bytes.to_vec(),
                resp_bytes: Vec::new(),
                interim_raw: Vec::new(),
                http_version: "HTTP/1.1".into(),
                status_code: None,
                resp_headers: Vec::new(),
                attempt_state: "failed".into(),
                failure_stage: "upstream_write".into(),
                truncated: false,
                error_text: format!("upstream write failed: {e}"),
                transforms,
            };
        }
        Err(_) => {
            return TransmitOutcome {
                req_bytes_stored: req_bytes.to_vec(),
                resp_bytes: Vec::new(),
                interim_raw: Vec::new(),
                http_version: "HTTP/1.1".into(),
                status_code: None,
                resp_headers: Vec::new(),
                attempt_state: "failed".into(),
                failure_stage: "timeout".into(),
                truncated: false,
                error_text: format!("request write timeout ({}ms)", routing.io_timeout_ms),
                transforms,
            };
        }
    }

    let mut leftover = Vec::new();
    match tokio::time::timeout(
        io_timeout,
        read_raw_http_response_detailed(&mut connected.stream, &mut leftover, method, limits),
    )
    .await
    {
        Ok(Ok(msg)) => {
            if !msg.interim_raw.is_empty() {
                transforms.push(format!("wire.interim_responses:{}", msg.interim_raw.len()));
            }
            if !msg.trailers.is_empty() {
                transforms.push(format!("wire.chunked_trailers:{}", msg.trailers.len()));
            }
            let parsed_resp = parse_raw_response(&msg.raw).ok();
            let status_code = parsed_resp.as_ref().map(|r| r.status_code);
            let resp_headers = parsed_resp
                .as_ref()
                .map(|r| r.headers.clone())
                .unwrap_or_default();
            TransmitOutcome {
                req_bytes_stored: req_bytes.to_vec(),
                resp_bytes: msg.raw,
                interim_raw: msg.interim_raw,
                http_version: parsed_resp
                    .map(|r| r.version)
                    .unwrap_or_else(|| "HTTP/1.1".into()),
                status_code,
                resp_headers,
                attempt_state: msg.completeness.attempt_state().to_string(),
                failure_stage: msg.completeness.failure_stage().to_string(),
                truncated: msg.completeness.is_truncated(),
                error_text: msg.completeness.describe(),
                transforms,
            }
        }
        Ok(Err(e)) => TransmitOutcome {
            req_bytes_stored: req_bytes.to_vec(),
            resp_bytes: leftover,
            interim_raw: Vec::new(),
            http_version: "HTTP/1.1".into(),
            status_code: None,
            resp_headers: Vec::new(),
            attempt_state: "failed".into(),
            failure_stage: "upstream_read".into(),
            truncated: false,
            error_text: format!("response read failed: {e}"),
            transforms,
        },
        Err(_) => TransmitOutcome {
            req_bytes_stored: req_bytes.to_vec(),
            resp_bytes: leftover,
            interim_raw: Vec::new(),
            http_version: "HTTP/1.1".into(),
            status_code: None,
            resp_headers: Vec::new(),
            attempt_state: "failed".into(),
            failure_stage: "timeout".into(),
            truncated: false,
            error_text: format!("response read timeout ({}ms)", routing.io_timeout_ms),
            transforms,
        },
    }
}

#[allow(dead_code)]
fn _completeness_check(_: &WireCompleteness, _: &WireMessageRead) {}
