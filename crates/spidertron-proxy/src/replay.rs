use crate::ca::build_upstream_tls_config;
use crate::events::NodeEvent;
use crate::scanner::run_passive_checks;
use crate::wire::read_raw_http_response;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, TrafficSource};
use spidertron_core::http::{
    header_value, parse_raw_request, parse_raw_response, recalculate_content_length,
};
use spidertron_core::scope::is_in_scope;
use spidertron_store::{ExchangeSummary, NewExchange, ProjectStore};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tokio_rustls::TlsConnector;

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
    pub error_text: String,
}

/// Send raw HTTP wire bytes directly over TCP or TLS without high-level client header normalization,
/// and persist EVERY outbound+inbound exchange into `store`.
pub async fn send_raw_request(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    params: ReplayRequestParams,
) -> ReplaySendOutcome {
    let req_bytes = if params.auto_content_length {
        recalculate_content_length(&params.raw_request)
    } else {
        params.raw_request.clone()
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
    let (resp_bytes, error_text) = match transmit_raw(
        &params.target_host,
        params.target_port,
        params.use_tls,
        &req_bytes,
        &method,
    )
    .await
    {
        Ok(bytes) => (bytes, String::new()),
        Err(err) => (Vec::new(), err),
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

    let exchange_id = new_id();
    let new_ex = NewExchange {
        id: exchange_id.clone(),
        project_id: params.project_id.clone(),
        scheme,
        host: params.target_host.clone(),
        port: params.target_port,
        method,
        path,
        query,
        http_version: version,
        status_code,
        content_type,
        duration_ms,
        req_raw: req_bytes.clone(),
        resp_raw: resp_bytes.clone(),
        req_headers,
        resp_headers,
        source: params.source,
        attribution: params.attribution.clone(),
        parent_exchange_id: params.parent_exchange_id,
        in_scope,
        intercepted: false,
        modified: params.auto_content_length && req_bytes != params.raw_request,
        is_websocket: false,
        tags: vec![],
        notes: String::new(),
        error_text: error_text.clone(),
        created_at_ms: now_ms(),
    };

    let summary = store
        .insert_exchange(&new_ex)
        .expect("failed to log replay exchange");
    let _ = events.send(NodeEvent::ExchangeRecorded(summary.clone()));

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

    ReplaySendOutcome {
        exchange: summary,
        raw_request: req_bytes,
        raw_response: resp_bytes,
        error_text,
    }
}

async fn transmit_raw(
    host: &str,
    port: u16,
    use_tls: bool,
    req_bytes: &[u8],
    method: &str,
) -> Result<Vec<u8>, String> {
    let addr = format!("{host}:{port}");
    let tcp = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| format!("connect timeout to {addr}"))?
    .map_err(|e| format!("connect failed to {addr}: {e}"))?;

    if use_tls {
        let tls_cfg = build_upstream_tls_config();
        let connector = TlsConnector::from(tls_cfg);
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| format!("invalid TLS server name: {host}"))?;
        let mut tls_stream = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| format!("TLS handshake timeout to {addr}"))?
        .map_err(|e| format!("TLS handshake failed to {addr}: {e}"))?;

        tls_stream
            .write_all(req_bytes)
            .await
            .map_err(|e| format!("TLS write failed: {e}"))?;
        tls_stream
            .flush()
            .await
            .map_err(|e| format!("TLS flush failed: {e}"))?;

        let mut leftover = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            read_raw_http_response(&mut tls_stream, &mut leftover, method),
        )
        .await
        .map_err(|_| "response read timeout".to_string())?
        .map_err(|e| format!("TLS response read failed: {e}"))
    } else {
        let mut tcp = tcp;
        tcp.write_all(req_bytes)
            .await
            .map_err(|e| format!("TCP write failed: {e}"))?;
        tcp.flush()
            .await
            .map_err(|e| format!("TCP flush failed: {e}"))?;

        let mut leftover = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            read_raw_http_response(&mut tcp, &mut leftover, method),
        )
        .await
        .map_err(|_| "response read timeout".to_string())?
        .map_err(|e| format!("TCP response read failed: {e}"))
    }
}
