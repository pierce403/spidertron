use crate::ca::build_upstream_tls_config;
use crate::events::NodeEvent;
use crate::scanner::run_passive_checks;
use crate::wire::{
    read_raw_http_response_detailed, WireCompleteness, WireMessageRead, WireReadLimits,
};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, TrafficSource};
use spidertron_core::http::{
    header_value, parse_raw_request, parse_raw_response, recalculate_content_length_with_trace,
};
use spidertron_core::scope::is_in_scope;
use spidertron_store::{ExchangeSummary, NewExchange, ProjectStore};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tokio_rustls::TlsConnector;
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
}

#[derive(Debug, Clone)]
pub struct ReplaySendOutcome {
    pub exchange: ExchangeSummary,
    pub raw_request: Vec<u8>,
    pub raw_response: Vec<u8>,
    pub interim_responses: Vec<Vec<u8>>,
    pub error_text: String,
}

struct TransmitFailure {
    stage: &'static str,
    message: String,
    partial_raw: Vec<u8>,
    interim_raw: Vec<Vec<u8>>,
}

/// Send raw HTTP wire bytes directly over TCP or TLS without high-level client header normalization,
/// and persist EVERY outbound+inbound attempt (including failures, timeouts, and partial reads) into `store`.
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

    let start = Instant::now();
    let (resp_bytes, interim_raw, attempt_state, failure_stage, truncated, error_text) =
        match transmit_raw(
            &params.target_host,
            params.target_port,
            params.use_tls,
            &req_bytes,
            &method,
            limits,
        )
        .await
        {
            Ok(msg) => {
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
            Err(fail) => (
                fail.partial_raw,
                fail.interim_raw,
                "failed".to_string(),
                fail.stage.to_string(),
                false,
                fail.message,
            ),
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
    host: &str,
    port: u16,
    use_tls: bool,
    req_bytes: &[u8],
    method: &str,
    limits: WireReadLimits,
) -> Result<WireMessageRead, TransmitFailure> {
    let addr = format!("{host}:{port}");
    let tcp = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| TransmitFailure {
        stage: "timeout",
        message: format!("connect timeout to {addr}"),
        partial_raw: Vec::new(),
        interim_raw: Vec::new(),
    })?
    .map_err(|e| TransmitFailure {
        stage: "upstream_connect",
        message: format!("connect failed to {addr}: {e}"),
        partial_raw: Vec::new(),
        interim_raw: Vec::new(),
    })?;

    if use_tls {
        let tls_cfg = build_upstream_tls_config();
        let connector = TlsConnector::from(tls_cfg);
        let server_name =
            ServerName::try_from(host.to_string()).map_err(|_| TransmitFailure {
                stage: "upstream_tls",
                message: format!("invalid TLS server name: {host}"),
                partial_raw: Vec::new(),
                interim_raw: Vec::new(),
            })?;
        let mut tls_stream = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| TransmitFailure {
            stage: "timeout",
            message: format!("TLS handshake timeout to {addr}"),
            partial_raw: Vec::new(),
            interim_raw: Vec::new(),
        })?
        .map_err(|e| TransmitFailure {
            stage: "upstream_tls",
            message: format!("TLS handshake failed to {addr}: {e}"),
            partial_raw: Vec::new(),
            interim_raw: Vec::new(),
        })?;

        tls_stream
            .write_all(req_bytes)
            .await
            .map_err(|e| TransmitFailure {
                stage: "upstream_write",
                message: format!("TLS write failed: {e}"),
                partial_raw: Vec::new(),
                interim_raw: Vec::new(),
            })?;
        tls_stream.flush().await.map_err(|e| TransmitFailure {
            stage: "upstream_write",
            message: format!("TLS flush failed: {e}"),
            partial_raw: Vec::new(),
            interim_raw: Vec::new(),
        })?;

        let mut leftover = Vec::new();
        match tokio::time::timeout(
            std::time::Duration::from_secs(20),
            read_raw_http_response_detailed(&mut tls_stream, &mut leftover, method, limits),
        )
        .await
        {
            Ok(Ok(msg)) => Ok(msg),
            Ok(Err(e)) => Err(TransmitFailure {
                stage: "upstream_read",
                message: format!("TLS response read failed: {e}"),
                partial_raw: leftover,
                interim_raw: Vec::new(),
            }),
            Err(_) => Err(TransmitFailure {
                stage: "timeout",
                message: "response read timeout".to_string(),
                partial_raw: leftover,
                interim_raw: Vec::new(),
            }),
        }
    } else {
        let mut tcp = tcp;
        tcp.write_all(req_bytes).await.map_err(|e| TransmitFailure {
            stage: "upstream_write",
            message: format!("TCP write failed: {e}"),
            partial_raw: Vec::new(),
            interim_raw: Vec::new(),
        })?;
        tcp.flush().await.map_err(|e| TransmitFailure {
            stage: "upstream_write",
            message: format!("TCP flush failed: {e}"),
            partial_raw: Vec::new(),
            interim_raw: Vec::new(),
        })?;

        let mut leftover = Vec::new();
        match tokio::time::timeout(
            std::time::Duration::from_secs(20),
            read_raw_http_response_detailed(&mut tcp, &mut leftover, method, limits),
        )
        .await
        {
            Ok(Ok(msg)) => Ok(msg),
            Ok(Err(e)) => Err(TransmitFailure {
                stage: "upstream_read",
                message: format!("TCP response read failed: {e}"),
                partial_raw: leftover,
                interim_raw: Vec::new(),
            }),
            Err(_) => Err(TransmitFailure {
                stage: "timeout",
                message: "response read timeout".to_string(),
                partial_raw: leftover,
                interim_raw: Vec::new(),
            }),
        }
    }
}

#[allow(dead_code)]
fn _completeness_check(_: &WireCompleteness) {}
