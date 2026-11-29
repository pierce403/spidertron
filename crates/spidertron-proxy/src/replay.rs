use crate::events::NodeEvent;
use crate::scanner::run_passive_checks;
use crate::transport::{connect_target, load_project_routing_config, TargetEndpoint};
use crate::wire::{
    read_raw_http_response_detailed, WireCompleteness, WireMessageRead, WireReadLimits,
};
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, TrafficSource};
use spidertron_core::http::{
    header_value, parse_raw_request, parse_raw_response, recalculate_content_length_with_trace,
};
use spidertron_core::routing::RoutingConfig;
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
}

#[derive(Debug, Clone)]
pub struct ReplaySendOutcome {
    pub exchange: ExchangeSummary,
    pub raw_request: Vec<u8>,
    pub raw_response: Vec<u8>,
    pub interim_responses: Vec<Vec<u8>>,
    pub error_text: String,
}

struct TransmitSuccess {
    msg: WireMessageRead,
    route_transforms: Vec<String>,
}

struct TransmitFailure {
    stage: &'static str,
    message: String,
    partial_raw: Vec<u8>,
    interim_raw: Vec<Vec<u8>>,
    route_transforms: Vec<String>,
}

/// Send raw HTTP wire bytes through Spidertron's shared PAR-02 transport/routing engine
/// (honoring project direct/HTTP CONNECT/HTTPS-proxy/SOCKS5 routes, DNS overrides, explicit
/// connect IP/Host/SNI separation, TLS verification, host-scoped mTLS, and deadlines) without
/// high-level client header normalization, and persist EVERY attempt (including failures,
/// timeouts, and partial reads) into `store`.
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
    let exchange_id = new_id();
    let mut transforms = Vec::new();
    let (req_bytes, cl_changed) = if params.auto_content_length {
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
    let version = parsed_req
        .as_ref()
        .map(|p| p.version.clone())
        .unwrap_or_else(|| "HTTP/1.1".into());
    let req_headers = parsed_req
        .as_ref()
        .map(|p| p.headers.clone())
        .unwrap_or_default();

    let scheme = if params.use_tls { "https" } else { "http" }.to_string();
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

    let mut endpoint = TargetEndpoint::new(&params.target_host, params.target_port, params.use_tls);
    endpoint.connect_ip_override = params.connect_ip.clone();
    endpoint.sni_override = params.sni_override.clone();

    let start = Instant::now();
    let (resp_bytes, interim_raw, attempt_state, failure_stage, truncated, error_text) =
        match transmit_raw(
            &endpoint,
            &routing_cfg,
            fallback_upstream.as_deref(),
            &req_bytes,
            &method,
            limits,
        )
        .await
        {
            Ok(ok) => {
                transforms.extend(ok.route_transforms);
                let msg = ok.msg;
                if !msg.interim_raw.is_empty() {
                    transforms.push(format!("wire.interim_responses:{}", msg.interim_raw.len()));
                }
                if !msg.trailers.is_empty() {
                    transforms.push(format!("wire.chunked_trailers:{}", msg.trailers.len()));
                }
                let state = msg.completeness.attempt_state().to_string();
                let stage = msg.completeness.failure_stage().to_string();
                let trunc = msg.completeness.is_truncated();
                let err = msg.completeness.describe();
                (msg.raw, msg.interim_raw, state, stage, trunc, err)
            }
            Err(fail) => {
                transforms.extend(fail.route_transforms);
                (
                    fail.partial_raw,
                    fail.interim_raw,
                    "failed".to_string(),
                    fail.stage.to_string(),
                    false,
                    fail.message,
                )
            }
        };
    let duration_ms = start.elapsed().as_millis() as i64;

    let parsed_resp = parse_raw_response(&resp_bytes).ok();
    let status_code = parsed_resp.as_ref().map(|r| r.status_code);
    let resp_headers = parsed_resp
        .as_ref()
        .map(|r| r.headers.clone())
        .unwrap_or_default();
    let content_type = header_value(&resp_headers, "content-type")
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
        http_version: version.clone(),
        status_code,
        content_type: content_type.clone(),
        duration_ms,
        req_raw: req_bytes.clone(),
        resp_raw: resp_bytes.clone(),
        req_original_raw,
        resp_original_raw: Vec::new(),
        interim_responses_raw: interim_raw.clone(),
        req_headers,
        resp_headers,
        source: params.source.clone(),
        attribution: params.attribution.clone(),
        parent_exchange_id: params.parent_exchange_id.clone(),
        in_scope,
        intercepted: false,
        modified: cl_changed,
        is_websocket: false,
        tags: vec![],
        notes: String::new(),
        error_text: error_text.clone(),
        attempt_state: attempt_state.clone(),
        failure_stage: failure_stage.clone(),
        transforms: transforms.clone(),
        truncated,
        created_at_ms,
    };

    let (summary, final_error_text) = match store.insert_exchange(&new_ex) {
        Ok(s) => {
            let _ = events.send(NodeEvent::ExchangeRecorded(s.clone()));
            if params.run_passive && !resp_bytes.is_empty() {
                let store_c = Arc::clone(&store);
                let events_c = events.clone();
                let pid = params.project_id.clone();
                let eid = exchange_id;
                let task_id = params.attribution.task_id.clone();
                tokio::spawn(async move {
                    run_passive_checks(store_c, events_c, &pid, &eid, task_id);
                });
            }
            (s, error_text)
        }
        Err(store_err) => {
            warn!("failed to persist replay exchange {exchange_id}: {store_err}");
            let combined_err = if error_text.is_empty() {
                format!("storage persist failed: {store_err}")
            } else {
                format!("{error_text}; storage persist failed: {store_err}")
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
                http_version: version,
                status_code,
                content_type,
                req_len: req_bytes.len() as i64,
                resp_len: resp_bytes.len() as i64,
                duration_ms,
                source: params.source,
                actor_name: params.attribution.actor_name,
                actor_kind: params.attribution.actor_kind,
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
                truncated,
                created_at_ms,
            };
            (fallback, combined_err)
        }
    };

    ReplaySendOutcome {
        exchange: summary,
        raw_request: req_bytes,
        raw_response: resp_bytes,
        interim_responses: interim_raw,
        error_text: final_error_text,
    }
}

async fn transmit_raw(
    endpoint: &TargetEndpoint,
    routing: &RoutingConfig,
    fallback_upstream: Option<&str>,
    req_bytes: &[u8],
    method: &str,
    limits: WireReadLimits,
) -> Result<TransmitSuccess, TransmitFailure> {
    let mut connected = connect_target(endpoint, routing, fallback_upstream)
        .await
        .map_err(|e| TransmitFailure {
            stage: e.stage,
            message: e.message,
            partial_raw: Vec::new(),
            interim_raw: Vec::new(),
            route_transforms: Vec::new(),
        })?;

    let io_timeout = Duration::from_millis(routing.io_timeout_ms.max(100));

    tokio::time::timeout(io_timeout, async {
        connected.stream.write_all(req_bytes).await?;
        connected.stream.flush().await
    })
    .await
    .map_err(|_| TransmitFailure {
        stage: "timeout",
        message: format!("request write timeout ({}ms)", routing.io_timeout_ms),
        partial_raw: Vec::new(),
        interim_raw: Vec::new(),
        route_transforms: connected.transforms.clone(),
    })?
    .map_err(|e| TransmitFailure {
        stage: "upstream_write",
        message: format!("upstream write failed: {e}"),
        partial_raw: Vec::new(),
        interim_raw: Vec::new(),
        route_transforms: connected.transforms.clone(),
    })?;

    let mut leftover = Vec::new();
    match tokio::time::timeout(
        io_timeout,
        read_raw_http_response_detailed(&mut connected.stream, &mut leftover, method, limits),
    )
    .await
    {
        Ok(Ok(msg)) => Ok(TransmitSuccess {
            msg,
            route_transforms: connected.transforms,
        }),
        Ok(Err(e)) => Err(TransmitFailure {
            stage: "upstream_read",
            message: format!("response read failed: {e}"),
            partial_raw: leftover,
            interim_raw: Vec::new(),
            route_transforms: connected.transforms,
        }),
        Err(_) => Err(TransmitFailure {
            stage: "timeout",
            message: format!("response read timeout ({}ms)", routing.io_timeout_ms),
            partial_raw: leftover,
            interim_raw: Vec::new(),
            route_transforms: connected.transforms,
        }),
    }
}

#[allow(dead_code)]
fn _completeness_check(_: &WireCompleteness) {}
