use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{ActorAttribution, ActorKind, AttributionBasis, TrafficSource};
use spidertron_core::fuzzer::AttackMode;
use spidertron_core::http::RawHeader;
use spidertron_core::ws::WsDirection;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub description: String,
    pub created_by: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRecord {
    pub id: String,
    pub project_id: String,
    pub title: String,
    pub description: String,
    pub status: String,
    pub assignee: String,
    pub external_ref: String,
    pub created_by: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewExchange {
    pub id: String,
    pub project_id: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub query: String,
    pub http_version: String,
    pub status_code: Option<u16>,
    pub content_type: String,
    pub duration_ms: i64,
    pub req_raw: Vec<u8>,
    pub resp_raw: Vec<u8>,
    #[serde(default)]
    pub req_original_raw: Vec<u8>,
    #[serde(default)]
    pub resp_original_raw: Vec<u8>,
    #[serde(default)]
    pub interim_responses_raw: Vec<Vec<u8>>,
    pub req_headers: Vec<RawHeader>,
    pub resp_headers: Vec<RawHeader>,
    pub source: TrafficSource,
    pub attribution: ActorAttribution,
    pub parent_exchange_id: Option<String>,
    pub in_scope: bool,
    pub intercepted: bool,
    pub modified: bool,
    pub is_websocket: bool,
    pub tags: Vec<String>,
    pub notes: String,
    pub error_text: String,
    #[serde(default = "default_attempt_state")]
    pub attempt_state: String,
    #[serde(default)]
    pub failure_stage: String,
    #[serde(default)]
    pub transforms: Vec<String>,
    #[serde(default)]
    pub truncated: bool,
    pub created_at_ms: i64,
}

pub fn default_attempt_state() -> String {
    "completed".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlPageCapture {
    pub exchange_id: String,
    pub sequence_num: i64,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: String,
    pub status_code: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExchangeSummary {
    pub id: String,
    pub project_id: String,
    pub sequence_num: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub query: String,
    pub http_version: String,
    pub status_code: Option<u16>,
    pub content_type: String,
    pub req_len: i64,
    pub resp_len: i64,
    pub duration_ms: i64,
    pub source: TrafficSource,
    pub actor_name: String,
    pub actor_kind: ActorKind,
    /// How `actor_name`/`actor_kind` were established. `unknown` for rows written before the
    /// basis was recorded.
    #[serde(default)]
    pub attribution_basis: AttributionBasis,
    pub task_id: Option<String>,
    pub parent_exchange_id: Option<String>,
    pub in_scope: bool,
    pub intercepted: bool,
    pub modified: bool,
    pub is_websocket: bool,
    pub tags: Vec<String>,
    pub notes: String,
    pub error_text: String,
    pub attempt_state: String,
    pub failure_stage: String,
    pub transforms: Vec<String>,
    pub truncated: bool,
    pub created_at_ms: i64,
}

impl ExchangeSummary {
    /// The attribution the exchange was recorded with, basis included.
    pub fn attribution(&self) -> ActorAttribution {
        ActorAttribution::new(self.actor_name.clone(), self.actor_kind.clone(), self.task_id.clone())
            .with_basis(self.attribution_basis)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExchangeDetail {
    pub summary: ExchangeSummary,
    pub req_raw: Vec<u8>,
    pub resp_raw: Vec<u8>,
    pub req_original_raw: Vec<u8>,
    pub resp_original_raw: Vec<u8>,
    pub interim_responses_raw: Vec<Vec<u8>>,
    pub req_raw_base64: String,
    pub resp_raw_base64: String,
    pub req_original_raw_base64: String,
    pub resp_original_raw_base64: String,
    pub interim_responses_base64: Vec<String>,
    pub req_text: String,
    pub resp_text: String,
    pub req_original_text: String,
    pub resp_original_text: String,
    pub interim_responses_text: Vec<String>,
    pub req_headers: Vec<RawHeader>,
    pub resp_headers: Vec<RawHeader>,
}

impl ExchangeDetail {
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        summary: ExchangeSummary,
        req_raw: Vec<u8>,
        resp_raw: Vec<u8>,
        req_original_raw: Vec<u8>,
        resp_original_raw: Vec<u8>,
        interim_responses_raw: Vec<Vec<u8>>,
        req_headers: Vec<RawHeader>,
        resp_headers: Vec<RawHeader>,
    ) -> Self {
        let req_raw_base64 = STANDARD.encode(&req_raw);
        let resp_raw_base64 = STANDARD.encode(&resp_raw);
        let req_original_raw_base64 = STANDARD.encode(&req_original_raw);
        let resp_original_raw_base64 = STANDARD.encode(&resp_original_raw);
        let interim_responses_base64 = interim_responses_raw
            .iter()
            .map(|b| STANDARD.encode(b))
            .collect();
        let req_text = String::from_utf8_lossy(&req_raw).to_string();
        let resp_text = String::from_utf8_lossy(&resp_raw).to_string();
        let req_original_text = String::from_utf8_lossy(&req_original_raw).to_string();
        let resp_original_text = String::from_utf8_lossy(&resp_original_raw).to_string();
        let interim_responses_text = interim_responses_raw
            .iter()
            .map(|b| String::from_utf8_lossy(b).to_string())
            .collect();
        Self {
            summary,
            req_raw,
            resp_raw,
            req_original_raw,
            resp_original_raw,
            interim_responses_raw,
            req_raw_base64,
            resp_raw_base64,
            req_original_raw_base64,
            resp_original_raw_base64,
            interim_responses_base64,
            req_text,
            resp_text,
            req_original_text,
            resp_original_text,
            interim_responses_text,
            req_headers,
            resp_headers,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExchangeFilter {
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub host_exact: Option<String>,
    pub port: Option<u16>,
    pub method: Option<String>,
    pub path_contains: Option<String>,
    pub path_prefix: Option<String>,
    pub status_min: Option<u16>,
    pub status_max: Option<u16>,
    pub content_type: Option<String>,
    pub source: Option<String>,
    pub actor_name: Option<String>,
    /// Exact `AttributionBasis::as_str()` value (for example `unauthenticated`).
    #[serde(default)]
    pub attribution_basis: Option<String>,
    pub task_id: Option<String>,
    pub in_scope_only: bool,
    pub websockets_only: bool,
    pub search: Option<String>,
    pub is_regex: bool,
    pub limit: usize,
    pub offset: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsFrameRecord {
    pub id: String,
    pub project_id: String,
    pub exchange_id: String,
    pub frame_index: i64,
    pub direction: WsDirection,
    pub opcode: u8,
    pub fin: bool,
    pub payload_raw: Vec<u8>,
    pub payload_base64: String,
    pub payload_text: String,
    pub modified: bool,
    pub dropped: bool,
    pub actor_name: String,
    pub actor_kind: ActorKind,
    pub task_id: Option<String>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplaySession {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub target_host: String,
    pub target_port: u16,
    pub use_tls: bool,
    pub raw_request: Vec<u8>,
    pub raw_request_base64: String,
    pub raw_request_text: String,
    pub auto_content_length: bool,
    pub source_exchange_id: Option<String>,
    pub actor_name: String,
    pub actor_kind: ActorKind,
    pub task_id: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayEntry {
    pub id: String,
    pub project_id: String,
    pub session_id: String,
    pub exchange_id: String,
    pub raw_request_text: String,
    pub raw_response_text: String,
    pub raw_request_base64: String,
    pub raw_response_base64: String,
    pub status_code: Option<u16>,
    pub duration_ms: i64,
    pub actor_name: String,
    pub actor_kind: ActorKind,
    pub task_id: Option<String>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzJobRecord {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub target_host: String,
    pub target_port: u16,
    pub use_tls: bool,
    pub attack_mode: AttackMode,
    pub template_raw: Vec<u8>,
    pub template_text: String,
    pub payload_sets: Vec<Vec<String>>,
    pub grep_pattern: String,
    pub concurrency: u32,
    pub delay_ms: u64,
    pub auto_content_length: bool,
    pub status: String,
    pub total_requests: i64,
    pub completed_requests: i64,
    pub actor_name: String,
    pub actor_kind: ActorKind,
    pub task_id: Option<String>,
    pub created_at_ms: i64,
    pub finished_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzResultRecord {
    pub id: String,
    pub project_id: String,
    pub job_id: String,
    pub exchange_id: Option<String>,
    pub iteration: i64,
    pub payloads: Vec<String>,
    pub status_code: Option<u16>,
    pub resp_len: i64,
    pub word_count: i64,
    pub line_count: i64,
    pub duration_ms: i64,
    pub grep_matched: bool,
    pub error_text: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingRecord {
    pub id: String,
    pub project_id: String,
    pub exchange_id: Option<String>,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub category: String,
    pub confidence: String,
    pub description: String,
    pub evidence: String,
    pub remediation: String,
    pub status: String,
    pub actor_name: String,
    pub actor_kind: ActorKind,
    pub task_id: Option<String>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionRecord {
    pub id: String,
    pub project_id: String,
    pub actor_name: String,
    pub actor_kind: ActorKind,
    pub action_type: String,
    pub task_id: Option<String>,
    pub target_type: String,
    pub target_id: String,
    pub summary: String,
    pub details: serde_json::Value,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActionFilter {
    pub actor_name: Option<String>,
    pub action_type: Option<String>,
    pub task_id: Option<String>,
    pub limit: usize,
}
