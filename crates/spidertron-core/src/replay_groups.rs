use crate::routing::ProtocolOverride;
use crate::sessions::TokenExtractor;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GroupExecutionMode {
    /// Execute steps sequentially on independent connections with variable extraction & interpolation.
    SequentialSeparate,
    /// Execute HTTP/1.1 steps sequentially over ONE single persistent keep-alive connection.
    SequentialSingleConnection,
    /// HTTP/1.1 last-byte synchronization: open all N sockets, send prefix bytes, barrier-release final byte simultaneously.
    ParallelLastByteSync,
    /// HTTP/2 grouped multiplexed burst: open ONE H2 connection and barrier-release all N streams together.
    ParallelH2SinglePacket,
}

impl Default for GroupExecutionMode {
    fn default() -> Self {
        GroupExecutionMode::SequentialSeparate
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayGroupStep {
    pub id: String,
    pub name: String,
    pub target_host: String,
    pub target_port: u16,
    #[serde(default)]
    pub use_tls: bool,
    #[serde(default)]
    pub raw_request_text: String,
    #[serde(default)]
    pub raw_request_base64: Option<String>,
    #[serde(default = "default_true")]
    pub auto_content_length: bool,
    #[serde(default)]
    pub connect_ip: Option<String>,
    #[serde(default)]
    pub sni_override: Option<String>,
    #[serde(default)]
    pub protocol: ProtocolOverride,
    /// Variables to extract from this step's response for interpolation (`{{var}}`) into later steps.
    #[serde(default)]
    pub extractors: Vec<TokenExtractor>,
    /// Optional status-code guard on the previous step (`None` = always run).
    #[serde(default)]
    pub require_prev_status_min: Option<u16>,
    #[serde(default)]
    pub require_prev_status_max: Option<u16>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayCollection {
    pub id: String,
    pub project_id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub execution_mode: GroupExecutionMode,
    #[serde(default)]
    pub follow_redirects: bool,
    #[serde(default = "default_max_redirects")]
    pub max_redirects: u8,
    #[serde(default)]
    pub stop_on_failure: bool,
    #[serde(default)]
    pub steps: Vec<ReplayGroupStep>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

fn default_max_redirects() -> u8 {
    5
}

impl ReplayCollection {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("replay collection name must not be empty".into());
        }
        if self.steps.is_empty() {
            return Err("replay collection must contain at least one step".into());
        }
        // Single-connection and HTTP/2 single-packet modes require all steps to share one target origin!
        if matches!(
            self.execution_mode,
            GroupExecutionMode::SequentialSingleConnection
                | GroupExecutionMode::ParallelH2SinglePacket
        ) {
            let first = &self.steps[0];
            for s in &self.steps[1..] {
                if !s.target_host.eq_ignore_ascii_case(&first.target_host)
                    || s.target_port != first.target_port
                    || s.use_tls != first.use_tls
                {
                    return Err(format!(
                        "execution mode {:?} requires all steps to share the same origin ({}:{}:tls={}); step '{}' targets {}:{}:tls={}",
                        self.execution_mode,
                        first.target_host,
                        first.target_port,
                        first.use_tls,
                        s.name,
                        s.target_host,
                        s.target_port,
                        s.use_tls
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayGroupStepResult {
    pub step_index: usize,
    pub step_id: String,
    pub step_name: String,
    pub skipped: bool,
    pub exchange_id: Option<String>,
    pub status_code: Option<u16>,
    pub connection_id: String,
    pub gate_released_at_us: u64,
    pub completed_at_us: u64,
    pub duration_ms: i64,
    pub extracted_vars: HashMap<String, String>,
    pub error_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayGroupRunResult {
    pub collection_id: String,
    pub collection_name: String,
    pub execution_mode: GroupExecutionMode,
    pub total_steps: usize,
    pub executed_steps: usize,
    pub sync_spread_us: Option<u64>,
    pub final_vars: HashMap<String, String>,
    pub results: Vec<ReplayGroupStepResult>,
}
