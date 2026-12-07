use crate::events::NodeEvent;
use crate::oast::OastManager;
use crate::browser_crawl::{BrowserEvent, BrowserRequest, BrowserSession};
use crate::browser_state::{BrowserCoverageGraph, BrowserStateObservation};
use crate::pools::{global_pool_manager, PoolBlockReason, PoolOutcomeAction, RequestRateGate};
use crate::replay::{send_raw_request, ReplayRequestParams};
use crate::scanner::{run_active_scan_with_limits, run_extended_active_scan_with_oast,
    run_intrusive_active_scan_with_oast,
    run_passive_checks_with_dedup, ActiveScanRequest, ActiveScanSummary, PassiveCheckCoverage,
    BASIC_ACTIVE_PER_ITEM_BUDGET};
use crate::scanner_registry::ActiveCheckCoverage;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, ActorKind, TrafficSource};
use spidertron_core::build_info::VERSION;
use spidertron_core::crawl::{
    extract_html_links, extract_html_links_with_inline_scripts, extract_inline_source_map_js_paths, extract_js_paths_limited, extract_js_source_map_reference, extract_json_next_urls, extract_manifest_shortcut_urls, extract_manifest_start_url, extract_next_link_header_urls, extract_openapi_get_urls, extract_refresh_header_url, extract_robots_urls, extract_service_desc_link_header_urls, extract_sitemap_link_header_urls, extract_sitemap_xml_urls, extract_source_map_js_paths,
    extract_text_sitemap_urls,
    is_crawlable_asset, parse_quickscan_target, resolve_url, CrawlUrl,
};
use spidertron_core::http::{decoded_body_view_bounded, find_header_end, header_value, parse_raw_response};
use spidertron_core::scope::{is_in_scope, ScopeRule, ScopeRuleType};
use spidertron_core::sitemap::{path_matches_prefix, SiteMapNodeKind};
use spidertron_store::{ExchangeSummary, ProjectStore, TaskRecord};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Read;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinSet;

pub const DEFAULT_AUDIT_REQUEST_LIMIT: u32 = 5_000;
pub const MAX_AUDIT_REQUEST_LIMIT: u32 = 5_000;
/// What a page limit of zero means inside the crawl loops: no limit.
pub const UNLIMITED_CRAWL_PAGES: u32 = u32::MAX;
pub const MAX_CRAWL_DEPTH: u32 = 8;

pub fn validate_crawl_depth(depth: u32) -> Result<u32, String> {
    if depth > MAX_CRAWL_DEPTH {
        return Err(format!("max_depth must be between 0 and {MAX_CRAWL_DEPTH}"));
    }
    Ok(depth)
}

fn default_audit_request_limit() -> u32 { DEFAULT_AUDIT_REQUEST_LIMIT }

fn validate_audit_request_limit(value: u32) -> Result<usize, String> {
    if (1..=MAX_AUDIT_REQUEST_LIMIT).contains(&value) {
        Ok(value as usize)
    } else {
        Err(format!("max_audit_requests must be between 1 and {MAX_AUDIT_REQUEST_LIMIT}"))
    }
}
pub const MAX_SELECTED_AUDIT_ITEMS: u32 = 5_000;
pub const DEFAULT_SELECTED_AUDIT_ITEMS: u32 = 5_000;
const SELECTED_AUDIT_PAGE_SIZE: usize = 256;
const MAX_BROWSER_TAB_ACTIVATIONS: u32 = 64;
const MAX_BROWSER_GET_FORM_SUBMISSIONS: u32 = 64;
const MAX_BROWSER_POST_FORM_SUBMISSIONS: u32 = 64;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuickScanOperation {
    #[default]
    Crawl,
    SelectedAudit,
}

#[derive(Debug, Clone)]
pub struct SelectedAuditTarget {
    pub node_id: String,
    pub kind: SiteMapNodeKind,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct StartSelectedAuditRequest {
    pub project_id: String,
    pub target: SelectedAuditTarget,
    pub audit_level: AuditLevel,
    pub max_audit_items: u32,
    pub max_audit_requests: u32,
    pub requests_per_second: Option<f64>,
    pub allow_state_changing: bool,
    pub attribution: ActorAttribution,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuickScanMode {
    Crawl,
    #[default]
    CrawlAndAudit,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CrawlEngine {
    #[default]
    Static,
    Browser,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditLevel {
    #[default]
    Passive,
    BasicActive,
    ExtendedActive,
    IntrusiveActive,
}

impl AuditLevel {
    fn includes_active(self) -> bool { self != Self::Passive }

    fn per_item_budget(self) -> usize {
        match self {
            Self::Passive => 0,
            Self::BasicActive => BASIC_ACTIVE_PER_ITEM_BUDGET,
            Self::ExtendedActive => 40,
            Self::IntrusiveActive => 48,
        }
    }
}

async fn run_audit_candidate(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    request: ActiveScanRequest,
    level: AuditLevel,
    max_probes: usize,
    rate_gate: Option<&RequestRateGate>,
    cancelled: Option<&AtomicBool>,
    oast: Option<&OastManager>,
) -> Result<ActiveScanSummary, String> {
    // A refused file request has no value to mutate; it gets the one path-level check.
    let refused_file = store.get_exchange(&request.project_id, &request.exchange_id).ok().flatten()
        .is_some_and(|detail| crate::scanner_extension_filter::is_candidate(&detail.summary));
    if refused_file {
        return crate::scanner_extension_filter::run_extension_filter_scan(
            store, events, request, max_probes, rate_gate, cancelled).await;
    }
    if level == AuditLevel::IntrusiveActive {
        run_intrusive_active_scan_with_oast(store, events, request, max_probes, rate_gate, cancelled, oast).await
    } else if level == AuditLevel::ExtendedActive {
        run_extended_active_scan_with_oast(store, events, request, max_probes, rate_gate, cancelled, oast).await
    } else {
        run_active_scan_with_limits(store, events, request, max_probes, rate_gate, cancelled).await
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartQuickScanRequest {
    pub project_id: String,
    pub target: String,
    #[serde(default)]
    pub branch_path_prefix: Option<String>,
    #[serde(default)]
    pub additional_seed_urls: Vec<String>,
    #[serde(default)]
    pub include_subdomains: bool,
    #[serde(default = "default_max_pages")]
    pub max_pages: u32,
    #[serde(default = "default_audit_request_limit")]
    pub max_audit_requests: u32,
    #[serde(default = "default_max_depth")]
    pub max_depth: u32,
    #[serde(default = "default_concurrency")]
    pub concurrency: u32,
    #[serde(default)]
    pub delay_ms: u64,
    #[serde(default)]
    pub mode: QuickScanMode,
    #[serde(default)]
    pub engine: CrawlEngine,
    #[serde(default)]
    pub allow_state_changing: bool,
    #[serde(default)]
    pub audit_level: AuditLevel,
    #[serde(default)]
    pub requests_per_second: Option<f64>,
    pub attribution: ActorAttribution,
    #[serde(default)]
    pub session_id: Option<String>,
    /// Optional explicit resource pool ID to govern shared concurrency, pacing, and request budget.
    #[serde(default)]
    pub pool_id: Option<String>,
}

/// Zero: a crawl has no page limit unless the request sets one.
fn default_max_pages() -> u32 {
    0
}

fn default_max_depth() -> u32 {
    3
}

fn default_concurrency() -> u32 {
    4
}

#[derive(Debug, Serialize)]
pub struct NodeReportSummary {
    pub id: String,
    pub created_at_ms: i64,
    pub operation: QuickScanOperation,
    pub mode: QuickScanMode,
    pub engine: CrawlEngine,
    pub branch_crawl: bool,
    pub audit_level: AuditLevel,
    pub status: String,
    pub findings_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickScanJobRecord {
    pub id: String,
    pub project_id: String,
    pub target_input: String,
    pub seed_url: String,
    #[serde(default)]
    pub branch_path_prefix: Option<String>,
    /// Distinct URLs supplied at branch job creation, before queue and scope filters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_start_url_count: Option<u32>,
    pub host: String,
    pub scope_rule_ids: Vec<String>,
    pub scope_added: bool,
    pub status: String,
    pub phase: String,
    pub max_pages: u32,
    #[serde(default = "default_audit_request_limit")]
    pub max_audit_requests: u32,
    pub max_depth: u32,
    #[serde(default)]
    pub engine: CrawlEngine,
    #[serde(default)]
    pub allow_state_changing: bool,
    #[serde(default)]
    pub browser_requests_sent: u32,
    #[serde(default)]
    pub browser_requests_blocked: u32,
    #[serde(default)]
    pub browser_tabs_activated: u32,
    #[serde(default)]
    pub browser_get_forms_submitted: u32,
    #[serde(default)]
    pub browser_forms_attempted: u32,
    #[serde(default)]
    pub browser_coverage: BrowserCoverageGraph,
    #[serde(default)]
    pub operation: QuickScanOperation,
    #[serde(default)]
    pub selected_node_id: Option<String>,
    #[serde(default)]
    pub audit_items_total: u32,
    #[serde(default)]
    pub selected_records_without_status: u32,
    #[serde(default)]
    pub selected_records_without_response_bytes: u32,
    #[serde(default)]
    pub max_audit_items: u32,
    #[serde(default)]
    pub audit_items_done: u32,
    #[serde(default)]
    pub audit_items_skipped: u32,
    #[serde(default)]
    pub mode: QuickScanMode,
    #[serde(default)]
    pub audit_level: AuditLevel,
    #[serde(default)]
    pub requests_per_second: Option<f64>,
    #[serde(default)]
    pub audit_requests_sent: u32,
    #[serde(default)]
    pub audit_checks_skipped: u32,
    #[serde(default)]
    pub audit_check_coverage: Vec<ActiveCheckCoverage>,
    #[serde(default)]
    pub audit_skip_reasons: Vec<String>,
    pub pages_crawled: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_responses: Option<CrawlMetadataResponses>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_metadata_samples: Option<Vec<SecurityMetadataSample>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub navigation_responses_missing: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_responses_missing: Option<u32>,
    #[serde(default)]
    pub depth_reached: u32,
    #[serde(default)]
    pub pages_by_depth: Vec<u32>,
    #[serde(default)]
    pub page_samples_by_depth: Vec<Vec<CrawlPageSample>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indexed_pages_by_depth: Option<Vec<u32>>,
    #[serde(default)]
    pub http_status_counts_by_depth: Vec<BTreeMap<String, u32>>,
    pub urls_discovered: u32,
    pub findings_count: u32,
    #[serde(default)]
    pub passive_responses_submitted: u32,
    #[serde(default)]
    pub passive_check_coverage: Vec<PassiveCheckCoverage>,
    pub current_url: String,
    pub error_text: String,
    pub actor_name: String,
    pub actor_kind: ActorKind,
    pub task_id: Option<String>,
    pub created_at_ms: i64,
    pub finished_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlPageSample {
    pub exchange_id: String,
    pub sequence_num: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityMetadataSample {
    pub exchange_id: String,
    pub path: String,
    pub status_code: Option<u16>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct CrawlMetadataResponses {
    pub discovery: u32,
    pub other: u32,
}

#[derive(Default)]
struct CrawlDepthReport {
    navigation_responses_missing: u32,
    metadata_responses_missing: u32,
    metadata: CrawlMetadataResponses,
    security_metadata_samples: Vec<SecurityMetadataSample>,
    counts: Vec<u32>,
    indexed: Vec<u32>,
    statuses: Vec<BTreeMap<String, u32>>,
    samples: Vec<Vec<CrawlPageSample>>,
}

impl CrawlDepthReport {
    fn record(&mut self, store: &dyn ProjectStore, job_id: &str, url: &CrawlUrl, depth: u32, exchange: &ExchangeSummary) {
        if is_crawl_metadata(url) {
            self.record_metadata(url, exchange.status_code, (exchange.sequence_num > 0).then_some(exchange.id.as_str()));
            return;
        }
        const SAMPLES_PER_DEPTH: usize = 8;
        let index = depth as usize;
        if self.counts.len() <= index {
            self.counts.resize(index + 1, 0);
            self.indexed.resize(index + 1, 0);
            self.samples.resize_with(index + 1, Vec::new);
            self.statuses.resize_with(index + 1, BTreeMap::new);
        }
        self.counts[index] = self.counts[index].saturating_add(1);
        let status = exchange.status_code.map(|code| code.to_string())
            .unwrap_or_else(|| "unavailable".to_owned());
        *self.statuses[index].entry(status).or_default() += 1;
        if exchange.sequence_num > 0 {
            match store.index_crawl_capture(&exchange.project_id, job_id, depth, exchange.sequence_num) {
                Ok(()) => self.indexed[index] += 1,
                Err(error) => tracing::warn!(%job_id, depth, %error, "Could not index saved crawl exchange"),
            }
        }
        if exchange.sequence_num > 0 && self.samples[index].len() < SAMPLES_PER_DEPTH {
            self.samples[index].push(CrawlPageSample {
                exchange_id: exchange.id.clone(),
                sequence_num: exchange.sequence_num,
            });
        }
    }

    fn record_metadata(&mut self, url: &CrawlUrl, status_code: Option<u16>, saved_exchange_id: Option<&str>) {
        if is_crawl_discovery_metadata(url) {
            self.metadata.discovery += 1;
            return;
        }
        self.metadata.other += 1;
        // A storage failure still counts as observed traffic but supplies no History link.
        const SAMPLE_LIMIT: usize = 16;
        if let Some(id) = saved_exchange_id.filter(|_| self.security_metadata_samples.len() < SAMPLE_LIMIT) {
            self.security_metadata_samples.push(SecurityMetadataSample {
                exchange_id: id.to_owned(),
                path: url.path.clone(),
                status_code,
            });
        }
    }

    fn record_missing(&mut self, url: &CrawlUrl) {
        if is_crawl_metadata(url) {
            self.metadata_responses_missing += 1;
        } else {
            self.navigation_responses_missing += 1;
        }
    }

    fn write_to(&self, job: &mut QuickScanJobRecord) {
        job.navigation_responses_missing = Some(self.navigation_responses_missing);
        job.metadata_responses_missing = Some(self.metadata_responses_missing);
        job.metadata_responses = Some(self.metadata);
        job.security_metadata_samples.get_or_insert_with(Vec::new).clone_from(&self.security_metadata_samples);
        job.depth_reached = self.counts.len().saturating_sub(1) as u32;
        job.pages_by_depth.clone_from(&self.counts);
        job.indexed_pages_by_depth.get_or_insert_with(Vec::new).clone_from(&self.indexed);
        job.page_samples_by_depth.clone_from(&self.samples);
        job.http_status_counts_by_depth.clone_from(&self.statuses);
    }
}

struct QuickScanControl {
    cancelled: AtomicBool,
    cancel_tx: watch::Sender<bool>,
}

enum CrawlFetchOutcome {
    Fetched {
        outcome: crate::replay::ReplaySendOutcome,
        pause_reason: Option<String>,
    },
    Blocked(PoolBlockReason),
}

struct BrowserCrawlContext {
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    project_id: String,
    target_host: String,
    target_port: u16,
    branch_path_prefix: Option<String>,
    branch_origin: Option<String>,
    include_subdomains: bool,
    attribution: ActorAttribution,
    session_id: Option<String>,
    pool_id: Option<String>,
    rate_gate: Option<Arc<RequestRateGate>>,
    allow_state_changing: bool,
    control: Arc<QuickScanControl>,
}

enum BrowserDispatch {
    Blocked,
    Sent {
        url: CrawlUrl,
        outcome: crate::replay::ReplaySendOutcome,
        pause_reason: Option<String>,
    },
}

impl BrowserCrawlContext {
    async fn dispatch(&self, browser: &BrowserSession, request: BrowserRequest) -> Result<BrowserDispatch, String> {
        let parsed = parse_quickscan_target(&request.url);
        let method = request.method.to_ascii_uppercase();
        let safe_method = matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS");
        let opaque_body = request.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-type")
                && (value.to_ascii_lowercase().contains("multipart/form-data")
                    || value.to_ascii_lowercase().contains("application/octet-stream"))
        }) || request.post_data.as_deref().is_some_and(|body| body.contains('\u{fffd}'));
        let Some(url) = parsed.ok().map(|target| target.url) else {
            browser.fail_request(&request.id).await?;
            return Ok(BrowserDispatch::Blocked);
        };
        let base_host = self.target_host.strip_prefix("www.").unwrap_or(&self.target_host);
        let on_target = url.host == base_host
            || url.host == format!("www.{base_host}")
            || (self.include_subdomains && url.host.ends_with(&format!(".{base_host}")));
        let live_rules = self.store.list_scope_rules(&self.project_id).map_err(|e| e.to_string())?;
        if !on_target || url.port != self.target_port
            || self.branch_path_prefix.as_deref().is_some_and(|prefix|
                !path_matches_prefix(&url.path, prefix)
                    || self.branch_origin.as_deref() != Some(url.origin_key().as_str()))
            || !is_in_scope(&live_rules, &url.scheme, &url.host, url.port, &url.path, false)
            || (!safe_method && !self.allow_state_changing)
            || opaque_body
            || (request.has_post_data && request.post_data.is_none())
        {
            browser.fail_request(&request.id).await?;
            return Ok(BrowserDispatch::Blocked);
        }
        let mut cancelled = self.control.cancel_tx.subscribe();
        if self.control.cancelled.load(Ordering::SeqCst) {
            browser.fail_request(&request.id).await?;
            return Ok(BrowserDispatch::Blocked);
        }

        // Leave a request already on the wire to the existing capture path. A
        // paused browser request can still be stopped while it waits for admission.
        let lease = tokio::select! {
            biased;
            _ = cancelled.changed() => {
                browser.fail_request(&request.id).await?;
                return Ok(BrowserDispatch::Blocked);
            }
            result = async {
                let lease = global_pool_manager().acquire_lease(
                    self.store.as_ref(), &self.project_id, self.pool_id.as_deref(),
                    &url.scheme, &url.host, url.port, &url.path, true,
                ).await?;
                if let Some(gate) = self.rate_gate.as_deref() {
                    gate.wait().await;
                }
                Ok::<_, PoolBlockReason>(lease)
            } => result.map_err(|reason| reason.to_string())?,
        };
        let live_rules = self.store.list_scope_rules(&self.project_id).map_err(|e| e.to_string())?;
        if self.control.cancelled.load(Ordering::SeqCst)
            || !is_in_scope(&live_rules, &url.scheme, &url.host, url.port, &url.path, false)
        {
            browser.fail_request(&request.id).await?;
            return Ok(BrowserDispatch::Blocked);
        }

        let body = request.post_data.unwrap_or_default().into_bytes();
        let mut raw = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", method, url.request_target(), url.host_header()).into_bytes();
        for (name, value) in request.headers {
            if matches!(name.to_ascii_lowercase().as_str(),
                "host" | "content-length" | "connection" | "proxy-connection") {
                continue;
            }
            if name.is_empty() || name.bytes().any(|byte| byte <= 32 || byte >= 127 || byte == b':')
                || value.bytes().any(|byte| byte == b'\r' || byte == b'\n') {
                browser.fail_request(&request.id).await?;
                return Ok(BrowserDispatch::Blocked);
            }
            raw.extend_from_slice(name.as_bytes());
            raw.extend_from_slice(b": ");
            raw.extend_from_slice(value.as_bytes());
            raw.extend_from_slice(b"\r\n");
        }
        if !body.is_empty() {
            raw.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        raw.extend_from_slice(b"Connection: close\r\n\r\n");
        raw.extend_from_slice(&body);

        let outcome = send_raw_request(
            Arc::clone(&self.store), self.events.clone(), ReplayRequestParams {
                project_id: self.project_id.clone(),
                target_host: url.host.clone(), target_port: url.port, use_tls: url.use_tls(),
                raw_request: raw, auto_content_length: true, source: TrafficSource::Crawler,
                attribution: self.attribution.clone(), parent_exchange_id: None,
                run_passive: false, connect_ip: None, sni_override: None,
                protocol: Default::default(), raw_h2_headers: None,
                session_id: self.session_id.clone(), protected_fields: Vec::new(),
            }
        ).await;
        let mut pause_reason = None;
        if let Some(ref lease) = lease {
            let timed_out = outcome.exchange.failure_stage.contains("timeout")
                || outcome.error_text.to_ascii_lowercase().contains("timeout");
            if let PoolOutcomeAction::PauseJob(reason) = global_pool_manager().record_outcome(
                self.store.as_ref(), &self.project_id, &lease.pool_id,
                outcome.exchange.status_code, timed_out,
            ) {
                pause_reason = Some(reason);
            }
        }
        if outcome.raw_response.is_empty() {
            browser.fail_request(&request.id).await?;
        } else if let Err(error) = browser.fulfill_raw(&request.id, &outcome.raw_response, method == "HEAD").await {
            let _ = browser.fail_request(&request.id).await;
            return Err(error);
        }
        Ok(BrowserDispatch::Sent { url, outcome, pause_reason })
    }
}

struct BrowserFormDrain {
    runs: Vec<BrowserFormRun>,
    requests_sent: u32,
    requests_blocked: u32,
    forms_attempted: u32,
    pause_reason: Option<String>,
    limit_reached: bool,
    form_limit_reached: bool,
}

struct BrowserFormRun {
    action: String,
    outcomes: Vec<(CrawlUrl, crate::replay::ReplaySendOutcome)>,
    observation: BrowserStateObservation,
}

#[derive(Default)]
struct BrowserNetworkDrain {
    outcomes: Vec<(CrawlUrl, crate::replay::ReplaySendOutcome)>,
    requests_sent: u32,
    requests_blocked: u32,
    pause_reason: Option<String>,
    limit_reached: bool,
}

async fn drain_browser_interaction(
    browser: &mut BrowserSession,
    context: &BrowserCrawlContext,
    remaining_requests: u32,
    ctrl: &QuickScanControl,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<BrowserNetworkDrain, String> {
    let mut result = BrowserNetworkDrain::default();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut last_activity = tokio::time::Instant::now();
    loop {
        if ctrl.cancelled.load(Ordering::SeqCst) { break; }
        let until = (last_activity + std::time::Duration::from_millis(700)).min(deadline);
        let event = tokio::select! {
            _ = cancel_rx.changed() => { continue; }
            value = tokio::time::timeout_at(until, browser.next_event()) => value,
        };
        match event {
            Err(_) => break,
            Ok(Err(error)) => return Err(error),
            Ok(Ok(BrowserEvent::Load)) => {},
            Ok(Ok(BrowserEvent::Request(request))) => {
                if result.requests_sent >= remaining_requests {
                    browser.fail_request(&request.id).await?;
                    result.requests_blocked += 1;
                    result.limit_reached = true;
                } else {
                    match context.dispatch(browser, request).await? {
                        BrowserDispatch::Blocked => result.requests_blocked += 1,
                        BrowserDispatch::Sent { url, outcome, pause_reason } => {
                            result.requests_sent += 1;
                            result.outcomes.push((url, outcome));
                            if pause_reason.is_some() {
                                result.pause_reason = pause_reason;
                                break;
                            }
                        }
                    }
                }
                last_activity = tokio::time::Instant::now();
            }
        }
    }
    Ok(result)
}

struct BrowserGetFormRun {
    action: String,
    outcomes: Vec<(CrawlUrl, crate::replay::ReplaySendOutcome)>,
    observation: BrowserStateObservation,
}

struct BrowserGetFormDrain {
    runs: Vec<BrowserGetFormRun>,
    requests_sent: u32,
    requests_blocked: u32,
    forms_submitted: u32,
    pause_reason: Option<String>,
    request_limit_reached: bool,
    form_limit_reached: bool,
}

async fn dispatch_get_form_handlers(
    browser: &mut BrowserSession,
    context: &BrowserCrawlContext,
    seen: &mut HashSet<String>,
    remaining_requests: u32,
    remaining_forms: u32,
    ctrl: &QuickScanControl,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<BrowserGetFormDrain, String> {
    let mut result = BrowserGetFormDrain {
        runs: Vec::new(), requests_sent: 0, requests_blocked: 0,
        forms_submitted: 0, pause_reason: None,
        request_limit_reached: false, form_limit_reached: false,
    };
    let mut rejected = HashSet::new();
    loop {
        if ctrl.cancelled.load(Ordering::SeqCst) || result.pause_reason.is_some() { break; }
        // Reinspect after each submission: a handler can reveal the next form
        // without navigating, and the form indices can change with the DOM.
        let Some(candidate) = browser.get_forms().await?.into_iter()
            .find(|form| !seen.contains(&form.key()) && !rejected.contains(&form.key()))
        else { break; };
        if result.forms_submitted >= remaining_forms {
            result.form_limit_reached = true;
            break;
        }
        if result.requests_sent >= remaining_requests {
            result.request_limit_reached = true;
            break;
        }
        if !browser.submit_get_form(&candidate).await? {
            rejected.insert(candidate.key());
            continue;
        }
        // A prior candidate may have been hidden or invalid until this
        // handler changed the DOM; it can be reconsidered in the new state.
        rejected.clear();
        seen.insert(candidate.key());
        result.forms_submitted += 1;
        let drain = drain_browser_interaction(browser, context,
            remaining_requests.saturating_sub(result.requests_sent), ctrl, cancel_rx).await?;
        result.requests_sent += drain.requests_sent;
        result.requests_blocked += drain.requests_blocked;
        result.request_limit_reached |= drain.limit_reached;
        if drain.pause_reason.is_some() { result.pause_reason = drain.pause_reason; }
        let observation = browser.state_observation().await?;
        result.runs.push(BrowserGetFormRun {
            action: candidate.action(), outcomes: drain.outcomes, observation,
        });
        if result.request_limit_reached { break; }
    }
    Ok(result)
}

async fn dispatch_rendered_post_forms(
    browser: &mut BrowserSession,
    context: &BrowserCrawlContext,
    seen: &mut HashSet<String>,
    remaining_requests: u32,
    remaining_forms: u32,
    ctrl: &QuickScanControl,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<BrowserFormDrain, String> {
    let mut result = BrowserFormDrain {
        runs: Vec::new(), requests_sent: 0, requests_blocked: 0,
        forms_attempted: 0,
        pause_reason: None, limit_reached: false, form_limit_reached: false,
    };
    let mut rejected = HashSet::new();
    loop {
        if ctrl.cancelled.load(Ordering::SeqCst) || result.pause_reason.is_some() { break; }
        // A submit handler can reveal the next POST form without navigation.
        let Some(form) = browser.post_form_requests().await?.into_iter()
            .find(|form| !seen.contains(&form.key()) && !rejected.contains(&form.key()))
        else { break; };
        if result.forms_attempted >= remaining_forms {
            result.form_limit_reached = true;
            break;
        }
        if result.requests_sent >= remaining_requests {
            result.limit_reached = true;
            break;
        }
        if !browser.submit_post_form(&form).await? {
            rejected.insert(form.key());
            continue;
        }
        rejected.clear();
        seen.insert(form.key());
        result.forms_attempted += 1;
        let mut drain = drain_browser_interaction(browser, context,
            remaining_requests.saturating_sub(result.requests_sent), ctrl, cancel_rx).await?;
        // A plain form has no JavaScript request after default navigation is
        // suppressed. Send its recorded URL-encoded baseline exactly once.
        // A handler that issued any request owns its own workflow; avoid an
        // extra state-changing fallback send.
        if drain.requests_sent == 0 && drain.requests_blocked == 0
            && drain.pause_reason.is_none() && !drain.limit_reached
            && !ctrl.cancelled.load(Ordering::SeqCst) {
            browser.fetch_post_form(&form.request).await?;
            let fallback = drain_browser_interaction(browser, context,
                remaining_requests.saturating_sub(result.requests_sent), ctrl, cancel_rx).await?;
            drain.requests_sent += fallback.requests_sent;
            drain.requests_blocked += fallback.requests_blocked;
            drain.outcomes.extend(fallback.outcomes);
            drain.limit_reached |= fallback.limit_reached;
            if fallback.pause_reason.is_some() { drain.pause_reason = fallback.pause_reason; }
        }
        result.requests_sent += drain.requests_sent;
        result.requests_blocked += drain.requests_blocked;
        result.limit_reached |= drain.limit_reached;
        if drain.pause_reason.is_some() { result.pause_reason = drain.pause_reason; }
        let observation = browser.state_observation().await?;
        result.runs.push(BrowserFormRun {
            action: form.action(), outcomes: drain.outcomes, observation,
        });
        if result.limit_reached { break; }
    }
    Ok(result)
}

impl QuickScanRunner {
    #[allow(clippy::too_many_arguments)]
    async fn execute_browser_crawl(
        self: Arc<Self>,
        store: Arc<dyn ProjectStore>,
        events: broadcast::Sender<NodeEvent>,
        job_id: String,
        project_id: String,
        target: spidertron_core::crawl::QuickScanTarget,
        max_pages: u32,
        max_depth: u32,
        include_subdomains: bool,
        mode: QuickScanMode,
        audit_level: AuditLevel,
        audit_request_limit: usize,
        rate_gate: Option<Arc<RequestRateGate>>,
        attribution: ActorAttribution,
        session_id: Option<String>,
        pool_id: Option<String>,
        allow_state_changing: bool,
        branch_path_prefix: Option<String>,
        additional_seeds: Vec<CrawlUrl>,
        ctrl: Arc<QuickScanControl>,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
        let mut browser = match BrowserSession::launch().await {
            Ok(browser) => browser,
            Err(error) => {
                self.finish_job(store.as_ref(), &events, &job_id, 0, 1, 0, "failed", error, Some(now_ms()));
                return;
            }
        };
        let context = BrowserCrawlContext {
            store: Arc::clone(&store), events: events.clone(), project_id: project_id.clone(),
            target_host: target.url.host.clone(), target_port: target.url.port, include_subdomains,
            branch_path_prefix: branch_path_prefix.clone(),
            branch_origin: branch_path_prefix.as_ref().map(|_| target.url.origin_key()),
            attribution: attribution.clone(), session_id, pool_id,
            rate_gate: rate_gate.clone(), allow_state_changing, control: Arc::clone(&ctrl),
        };
        let mut visited = HashMap::new();
        let mut query_counts = HashMap::new();
        let mut queue = VecDeque::new();
        let mut queue_origins: HashMap<CrawlUrl, String> = HashMap::new();
        let mut browser_coverage = BrowserCoverageGraph::default();
        visited.insert(target.url.clone(), 0);
        query_counts.insert(target.url.path_key(), 1);
        queue.push_back((target.url.clone(), 0));
        if !additional_seeds.is_empty() {
            let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
            enqueue_candidates(
                additional_seeds, 0, max_depth, &target.url.host, target.url.port,
                include_subdomains, &live_rules, &mut visited, &mut query_counts, &mut queue,
            );
        }
        let mut pages_crawled = 0u32;
        let mut depth_report = CrawlDepthReport::default();
        let mut requests_sent = 0u32;
        let mut requests_blocked = 0u32;
        let mut tabs_activated = 0u32;
        let mut get_forms_submitted = 0u32;
        let mut seen_get_forms = HashSet::new();
        let mut forms_attempted = 0u32;
        let mut seen_post_forms = HashSet::new();
        let request_limit = max_pages.saturating_mul(12).max(20);
        let mut findings_count = 0u32;
        let mut passive_responses_submitted = 0u32;
        let mut passive_check_coverage = Vec::new();
        let mut origin_rule_seen = HashSet::new();
        let mut audit_candidates = Vec::new();
        let mut pause_reason = None;
        let mut incomplete_reason = None;
        let mut fatal_error = None;
        let mut page_limit_reason = None;

        while let Some((url, depth)) = queue.pop_front() {
            if ctrl.cancelled.load(Ordering::SeqCst) || pause_reason.is_some() || fatal_error.is_some() {
                break;
            }
            if pages_crawled >= max_pages || requests_sent >= request_limit {
                if pages_crawled >= max_pages {
                    // The loop has already taken this entry off the queue.
                    let current = (url, depth);
                    let remaining = std::iter::once(&current);
                    page_limit_reason = queued_page_limit_reason("browser", max_pages, remaining.chain(queue.iter()), &visited);
                }
                if requests_sent >= request_limit {
                    incomplete_reason.get_or_insert_with(|| format!("browser request limit of {request_limit} reached"));
                }
                break;
            }
            if visited.get(&url) != Some(&depth) { continue; }
            if url.port != target.url.port { requests_blocked += 1; continue; }
            if branch_path_prefix.as_deref().is_some_and(|prefix|
                !path_matches_prefix(&url.path, prefix) || url.origin_key() != target.url.origin_key()) {
                requests_blocked += 1;
                continue;
            }
            let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
            if !is_in_scope(&live_rules, &url.scheme, &url.host, url.port, &url.path, false) {
                pause_reason = Some(format!("scope revoked for {}", url.display_url()));
                break;
            }
            let parent_state_id = queue_origins.remove(&url);
            let current = url.display_url();
            self.update_job(store.as_ref(), &events, &job_id, |job| job.current_url = current.clone());
            if let Err(error) = browser.navigate(&current).await {
                fatal_error = Some(error);
                break;
            }
            pages_crawled += 1;
            self.update_job(store.as_ref(), &events, &job_id, |job| job.pages_crawled = pages_crawled);
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
            let mut load_seen = false;
            let mut main_response_seen = false;
            let mut main_page_counted = false;
            let mut last_activity = tokio::time::Instant::now();
            loop {
                if ctrl.cancelled.load(Ordering::SeqCst) { break; }
                // Some Chrome builds never emit Page.loadEventFired after a
                // failed cross-origin dependency. A captured main response and
                // quiet network period are sufficient to inspect the DOM.
                let quiet_period = if load_seen { 500 } else { 900 };
                let until = if main_response_seen {
                    (last_activity + std::time::Duration::from_millis(quiet_period)).min(deadline)
                } else { deadline };
                let event = tokio::select! {
                    _ = cancel_rx.changed() => { continue; }
                    result = tokio::time::timeout_at(until, browser.next_event()) => result,
                };
                match event {
                    Err(_) => {
                        if !main_response_seen || tokio::time::Instant::now() >= deadline {
                            incomplete_reason = Some(format!("browser page timed out: {current}"));
                        }
                        break;
                    }
                    Ok(Err(error)) => { fatal_error = Some(error); break; }
                    Ok(Ok(BrowserEvent::Load)) => {
                        load_seen = true;
                        last_activity = tokio::time::Instant::now();
                    }
                    Ok(Ok(BrowserEvent::Request(request))) => {
                        if requests_sent >= request_limit {
                            let _ = browser.fail_request(&request.id).await;
                            requests_blocked += 1;
                            incomplete_reason = Some(format!("browser request limit of {request_limit} reached"));
                            continue;
                        }
                        match context.dispatch(&browser, request).await {
                            Ok(BrowserDispatch::Blocked) => { requests_blocked += 1; }
                            Ok(BrowserDispatch::Sent { url: response_url, outcome, pause_reason: pr }) => {
                                requests_sent += 1;
                                if let Some(reason) = pr { pause_reason = Some(reason); }
                                if !outcome.raw_response.is_empty() {
                                    if response_url == url {
                                        main_response_seen = true;
                                        if !main_page_counted {
                                            depth_report.record(store.as_ref(), &job_id, &url, depth, &outcome.exchange);
                                            main_page_counted = true;
                                        }
                                    }
                                    if mode == QuickScanMode::CrawlAndAudit {
                                        let found = run_passive_checks_with_dedup(
                                            Arc::clone(&store), events.clone(), &project_id,
                                            &outcome.exchange.id, attribution.task_id.clone(),
                                            Some(&mut origin_rule_seen),
                                            Some(&mut passive_check_coverage),
                                        );
                                        passive_responses_submitted += 1;
                                        findings_count += found.len() as u32;
                                        if audit_level.includes_active()
                                            && is_active_audit_candidate(store.as_ref(), &outcome.exchange, audit_level, allow_state_changing) {
                                            audit_candidates.push(outcome.exchange.id.clone());
                                        }
                                    }
                                    let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                                    let next_depth = if is_crawl_metadata(&response_url) { depth } else { depth + 1 };
                                    enqueue_candidates(restrict_branch_candidates(extract_links_from_outcome(&response_url, &outcome, false), branch_path_prefix.as_deref(), &target.url),
                                        next_depth, max_depth, &target.url.host, target.url.port, include_subdomains,
                                        &live_rules, &mut visited, &mut query_counts, &mut queue);
                                    if pages_crawled == 1 && response_url == target.url && max_depth >= 1
                                        && branch_path_prefix.as_deref().is_none_or(|prefix| prefix == "/") {
                                        enqueue_candidates(initial_metadata_urls(&response_url, mode),
                                            0, max_depth, &target.url.host, target.url.port, include_subdomains,
                                            &live_rules, &mut visited, &mut query_counts, &mut queue);
                                    }
                                }
                            }
                            Err(error) => { fatal_error = Some(error); break; }
                        }
                        self.update_job(store.as_ref(), &events, &job_id, |job| {
                            job.browser_requests_sent = requests_sent;
                            depth_report.write_to(job);
                            job.browser_requests_blocked = requests_blocked;
                            job.urls_discovered = visited.len() as u32;
                            job.findings_count = findings_count;
                            job.passive_responses_submitted = passive_responses_submitted;
                            job.passive_check_coverage = passive_check_coverage.clone();
                        });
                        last_activity = tokio::time::Instant::now();
                    }
                }
            }
            if fatal_error.is_some() || ctrl.cancelled.load(Ordering::SeqCst) { break; }
            if !main_page_counted {
                depth_report.record_missing(&url);
                if is_crawl_metadata(&url) {
                    incomplete_reason.get_or_insert_with(|| "Metadata attempt ended without a captured response".into());
                }
                self.update_job(store.as_ref(), &events, &job_id, |job| depth_report.write_to(job));
            }
            let observation = match browser.state_observation().await {
                Ok(observation) => observation,
                Err(error) => { fatal_error = Some(error); break; }
            };
            let document_url = observation.url.clone();
            let html = observation.html.clone();
            let mut current_state_id = browser_coverage.observe(
                observation, depth, parent_state_id.as_deref(), "navigate");
            self.update_job(store.as_ref(), &events, &job_id,
                |job| job.browser_coverage = browser_coverage.clone());
            if let Ok(document) = parse_quickscan_target(&document_url) {
                let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                enqueue_candidates(restrict_branch_candidates(extract_html_links(&document.url, &html), branch_path_prefix.as_deref(), &target.url), depth + 1,
                    max_depth, &target.url.host, target.url.port, include_subdomains, &live_rules,
                    &mut visited, &mut query_counts, &mut queue);
            }
            if depth < max_depth && pause_reason.is_none() {
                match browser.get_forms().await {
                    Ok(forms) => {
                        let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                        let urls = forms.into_iter().filter_map(|form|
                            parse_quickscan_target(&form.url).ok().map(|target| target.url)).collect();
                        enqueue_browser_form_candidates(restrict_branch_candidates(urls, branch_path_prefix.as_deref(), &target.url), depth + 1, max_depth, &target.url.host,
                            target.url.port,
                            include_subdomains, &live_rules, &mut visited, &mut query_counts,
                            &mut queue);
                    }
                    Err(error) => { fatal_error = Some(error); break; }
                }
            }
            if let Some(ref state_id) = current_state_id {
                assign_browser_queue_origins(&queue, &mut queue_origins, state_id, max_pages as usize);
            }
            if depth < max_depth && pause_reason.is_none() {
                let drain = match dispatch_get_form_handlers(
                    &mut browser, &context, &mut seen_get_forms,
                    request_limit.saturating_sub(requests_sent),
                    MAX_BROWSER_GET_FORM_SUBMISSIONS.saturating_sub(get_forms_submitted),
                    &ctrl, &mut cancel_rx,
                ).await {
                    Ok(drain) => drain,
                    Err(error) => { fatal_error = Some(error); break; }
                };
                requests_sent += drain.requests_sent;
                requests_blocked += drain.requests_blocked;
                get_forms_submitted += drain.forms_submitted;
                if drain.request_limit_reached {
                    incomplete_reason.get_or_insert_with(||
                        format!("browser request limit of {request_limit} reached"));
                }
                if drain.form_limit_reached {
                    incomplete_reason.get_or_insert_with(||
                        format!("browser GET form submission limit of {MAX_BROWSER_GET_FORM_SUBMISSIONS} reached"));
                }
                if drain.pause_reason.is_some() { pause_reason = drain.pause_reason; }
                for run in drain.runs {
                    for (response_url, outcome) in run.outcomes {
                        if outcome.raw_response.is_empty() { continue; }
                        if mode == QuickScanMode::CrawlAndAudit {
                            passive_responses_submitted += 1;
                            findings_count += run_passive_checks_with_dedup(
                                Arc::clone(&store), events.clone(), &project_id,
                                &outcome.exchange.id, attribution.task_id.clone(),
                                Some(&mut origin_rule_seen),
                                Some(&mut passive_check_coverage),
                            ).len() as u32;
                            if audit_level.includes_active()
                                && is_active_audit_candidate(store.as_ref(), &outcome.exchange, audit_level, allow_state_changing) {
                                audit_candidates.push(outcome.exchange.id.clone());
                            }
                        }
                        let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                        enqueue_candidates(restrict_branch_candidates(extract_links_from_outcome(&response_url, &outcome, false), branch_path_prefix.as_deref(), &target.url),
                            depth + 1, max_depth, &target.url.host, target.url.port, include_subdomains,
                            &live_rules, &mut visited, &mut query_counts, &mut queue);
                    }
                    let document_url = run.observation.url.clone();
                    let html = run.observation.html.clone();
                    current_state_id = browser_coverage.observe(
                        run.observation, depth, current_state_id.as_deref(),
                        &run.action);
                    if let Ok(document) = parse_quickscan_target(&document_url) {
                        let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                        enqueue_candidates(restrict_branch_candidates(extract_html_links(&document.url, &html), branch_path_prefix.as_deref(), &target.url), depth + 1,
                            max_depth, &target.url.host, target.url.port, include_subdomains, &live_rules,
                            &mut visited, &mut query_counts, &mut queue);
                    }
                    if let Some(ref state_id) = current_state_id {
                        assign_browser_queue_origins(&queue, &mut queue_origins, state_id, max_pages as usize);
                    }
                }
                self.update_job(store.as_ref(), &events, &job_id, |job| {
                    job.browser_requests_sent = requests_sent;
                    job.browser_requests_blocked = requests_blocked;
                    job.browser_get_forms_submitted = get_forms_submitted;
                    job.browser_coverage = browser_coverage.clone();
                    job.urls_discovered = visited.len() as u32;
                    job.findings_count = findings_count;
                    job.passive_responses_submitted = passive_responses_submitted;
                    job.passive_check_coverage = passive_check_coverage.clone();
                });
            }
            if depth < max_depth && allow_state_changing && pause_reason.is_none() {
                let drain = match dispatch_rendered_post_forms(
                    &mut browser, &context, &mut seen_post_forms,
                    request_limit.saturating_sub(requests_sent),
                    MAX_BROWSER_POST_FORM_SUBMISSIONS.saturating_sub(forms_attempted),
                    &ctrl, &mut cancel_rx,
                ).await {
                    Ok(drain) => drain,
                    Err(error) => { fatal_error = Some(error); break; }
                };
                requests_sent += drain.requests_sent;
                requests_blocked += drain.requests_blocked;
                forms_attempted += drain.forms_attempted;
                if drain.limit_reached {
                    incomplete_reason.get_or_insert_with(||
                        format!("browser request limit of {request_limit} reached"));
                }
                if drain.form_limit_reached {
                    incomplete_reason.get_or_insert_with(||
                        format!("browser POST form submission limit of {MAX_BROWSER_POST_FORM_SUBMISSIONS} reached"));
                }
                if drain.pause_reason.is_some() { pause_reason = drain.pause_reason; }
                for run in drain.runs {
                    for (response_url, outcome) in run.outcomes {
                        if outcome.raw_response.is_empty() { continue; }
                        if mode == QuickScanMode::CrawlAndAudit {
                            passive_responses_submitted += 1;
                            findings_count += run_passive_checks_with_dedup(
                                Arc::clone(&store), events.clone(), &project_id,
                                &outcome.exchange.id, attribution.task_id.clone(),
                                Some(&mut origin_rule_seen),
                                Some(&mut passive_check_coverage),
                            ).len() as u32;
                            if audit_level.includes_active()
                                && is_active_audit_candidate(store.as_ref(), &outcome.exchange, audit_level, true) {
                                audit_candidates.push(outcome.exchange.id.clone());
                            }
                        }
                        let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                        enqueue_candidates(restrict_branch_candidates(extract_links_from_outcome(&response_url, &outcome, false), branch_path_prefix.as_deref(), &target.url),
                            depth + 1, max_depth, &target.url.host, target.url.port, include_subdomains,
                            &live_rules, &mut visited, &mut query_counts, &mut queue);
                    }
                    let document_url = run.observation.url.clone();
                    let html = run.observation.html.clone();
                    current_state_id = browser_coverage.observe(
                        run.observation, depth, current_state_id.as_deref(),
                        &run.action);
                    if let Ok(document) = parse_quickscan_target(&document_url) {
                        let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                        enqueue_candidates(restrict_branch_candidates(extract_html_links(&document.url, &html), branch_path_prefix.as_deref(), &target.url), depth + 1,
                            max_depth, &target.url.host, target.url.port, include_subdomains, &live_rules,
                            &mut visited, &mut query_counts, &mut queue);
                    }
                    if let Some(ref state_id) = current_state_id {
                        assign_browser_queue_origins(&queue, &mut queue_origins, state_id, max_pages as usize);
                    }
                }
                self.update_job(store.as_ref(), &events, &job_id, |job| {
                    job.browser_requests_sent = requests_sent;
                    job.browser_requests_blocked = requests_blocked;
                    job.browser_forms_attempted = forms_attempted;
                    job.browser_coverage = browser_coverage.clone();
                    job.urls_discovered = visited.len() as u32;
                    job.findings_count = findings_count;
                    job.passive_responses_submitted = passive_responses_submitted;
                    job.passive_check_coverage = passive_check_coverage.clone();
                });
            }
            if let Some(ref state_id) = current_state_id {
                assign_browser_queue_origins(&queue, &mut queue_origins, state_id, max_pages as usize);
            }
            // Tab controls can reveal same-URL views and start asynchronous
            // requests. Activate only visible, enabled tabs, never generic
            // buttons. Fetch interception still enforces scope and the same
            // request/rate budgets for every resulting request.
            if depth < max_depth && pause_reason.is_none() {
                let candidates = match browser.tab_candidates().await {
                    Ok(candidates) => candidates,
                    Err(error) => { fatal_error = Some(error); break; }
                };
                for index in candidates {
                    if ctrl.cancelled.load(Ordering::SeqCst) || pause_reason.is_some()
                        || fatal_error.is_some() { break; }
                    if tabs_activated >= MAX_BROWSER_TAB_ACTIVATIONS {
                        incomplete_reason.get_or_insert_with(||
                            format!("browser tab activation limit of {MAX_BROWSER_TAB_ACTIVATIONS} reached"));
                        break;
                    }
                    if requests_sent >= request_limit {
                        incomplete_reason.get_or_insert_with(||
                            format!("browser request limit of {request_limit} reached"));
                        break;
                    }
                    let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                    if !is_in_scope(&live_rules, &url.scheme, &url.host, url.port, &url.path, false) {
                        pause_reason = Some(format!("scope revoked for {}", url.display_url()));
                        break;
                    }
                    match browser.activate_tab(index).await {
                        Ok(true) => {
                            tabs_activated += 1;
                            self.update_job(store.as_ref(), &events, &job_id,
                                |job| job.browser_tabs_activated = tabs_activated);
                        }
                        Ok(false) => continue,
                        Err(error) => { fatal_error = Some(error); break; }
                    }
                    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                    let mut last_activity = tokio::time::Instant::now();
                    loop {
                        if ctrl.cancelled.load(Ordering::SeqCst) { break; }
                        let until = (last_activity + std::time::Duration::from_millis(700)).min(deadline);
                        let event = tokio::select! {
                            _ = cancel_rx.changed() => { continue; }
                            result = tokio::time::timeout_at(until, browser.next_event()) => result,
                        };
                        match event {
                            Err(_) => {
                                if tokio::time::Instant::now() >= deadline {
                                    incomplete_reason.get_or_insert_with(||
                                        format!("browser tab timed out: {current}"));
                                }
                                break;
                            }
                            Ok(Err(error)) => { fatal_error = Some(error); break; }
                            Ok(Ok(BrowserEvent::Load)) => {}
                            Ok(Ok(BrowserEvent::Request(request))) => {
                                if requests_sent >= request_limit {
                                    let _ = browser.fail_request(&request.id).await;
                                    requests_blocked += 1;
                                    incomplete_reason.get_or_insert_with(||
                                        format!("browser request limit of {request_limit} reached"));
                                    continue;
                                }
                                match context.dispatch(&browser, request).await {
                                    Ok(BrowserDispatch::Blocked) => { requests_blocked += 1; }
                                    Ok(BrowserDispatch::Sent { url: response_url, outcome, pause_reason: pr }) => {
                                        requests_sent += 1;
                                        if let Some(reason) = pr { pause_reason = Some(reason); }
                                        if !outcome.raw_response.is_empty() {
                                            if mode == QuickScanMode::CrawlAndAudit {
                                                let found = run_passive_checks_with_dedup(
                                                    Arc::clone(&store), events.clone(), &project_id,
                                                    &outcome.exchange.id, attribution.task_id.clone(),
                                                    Some(&mut origin_rule_seen),
                                                    Some(&mut passive_check_coverage),
                                                );
                                                passive_responses_submitted += 1;
                                                findings_count += found.len() as u32;
                                                if audit_level.includes_active()
                                                    && is_active_audit_candidate(store.as_ref(), &outcome.exchange, audit_level, allow_state_changing) {
                                                    audit_candidates.push(outcome.exchange.id.clone());
                                                }
                                            }
                                            let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                                            enqueue_candidates(restrict_branch_candidates(extract_links_from_outcome(&response_url, &outcome, false), branch_path_prefix.as_deref(), &target.url),
                                                depth + 1, max_depth, &target.url.host, target.url.port, include_subdomains,
                                                &live_rules, &mut visited, &mut query_counts, &mut queue);
                                        }
                                    }
                                    Err(error) => { fatal_error = Some(error); break; }
                                }
                                self.update_job(store.as_ref(), &events, &job_id, |job| {
                                    job.browser_requests_sent = requests_sent;
                                    job.browser_requests_blocked = requests_blocked;
                                    job.urls_discovered = visited.len() as u32;
                                    job.findings_count = findings_count;
                                    job.passive_responses_submitted = passive_responses_submitted;
                                    job.passive_check_coverage = passive_check_coverage.clone();
                                });
                                last_activity = tokio::time::Instant::now();
                                if pause_reason.is_some() { break; }
                            }
                        }
                    }
                    if fatal_error.is_some() { break; }
                    let observation = match browser.state_observation().await {
                        Ok(observation) => observation,
                        Err(error) => { fatal_error = Some(error); break; }
                    };
                    let document_url = observation.url.clone();
                    let html = observation.html.clone();
                    current_state_id = browser_coverage.observe(
                        observation, depth, current_state_id.as_deref(),
                        &format!("tab:{index}"));
                    self.update_job(store.as_ref(), &events, &job_id,
                        |job| job.browser_coverage = browser_coverage.clone());
                    if let Ok(document) = parse_quickscan_target(&document_url) {
                        let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                        enqueue_candidates(restrict_branch_candidates(extract_html_links(&document.url, &html), branch_path_prefix.as_deref(), &target.url), depth + 1,
                            max_depth, &target.url.host, target.url.port, include_subdomains, &live_rules,
                            &mut visited, &mut query_counts, &mut queue);
                    }
                    match browser.get_forms().await {
                        Ok(forms) => {
                            let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                            let urls = forms.into_iter().filter_map(|form|
                                parse_quickscan_target(&form.url).ok().map(|target| target.url)).collect();
                            enqueue_browser_form_candidates(restrict_branch_candidates(urls, branch_path_prefix.as_deref(), &target.url), depth + 1, max_depth, &target.url.host,
                                target.url.port,
                                include_subdomains, &live_rules, &mut visited, &mut query_counts,
                                &mut queue);
                        }
                        Err(error) => { fatal_error = Some(error); break; }
                    }
                    if let Some(ref state_id) = current_state_id {
                        assign_browser_queue_origins(&queue, &mut queue_origins, state_id, max_pages as usize);
                    }
                    if pause_reason.is_none() {
                        let drain = match dispatch_get_form_handlers(
                            &mut browser, &context, &mut seen_get_forms,
                            request_limit.saturating_sub(requests_sent),
                            MAX_BROWSER_GET_FORM_SUBMISSIONS.saturating_sub(get_forms_submitted),
                            &ctrl, &mut cancel_rx,
                        ).await {
                            Ok(drain) => drain,
                            Err(error) => { fatal_error = Some(error); break; }
                        };
                        requests_sent += drain.requests_sent;
                        requests_blocked += drain.requests_blocked;
                        get_forms_submitted += drain.forms_submitted;
                        if drain.request_limit_reached {
                            incomplete_reason.get_or_insert_with(||
                                format!("browser request limit of {request_limit} reached"));
                        }
                        if drain.form_limit_reached {
                            incomplete_reason.get_or_insert_with(||
                                format!("browser GET form submission limit of {MAX_BROWSER_GET_FORM_SUBMISSIONS} reached"));
                        }
                        if drain.pause_reason.is_some() { pause_reason = drain.pause_reason; }
                        for run in drain.runs {
                            for (response_url, outcome) in run.outcomes {
                                if outcome.raw_response.is_empty() { continue; }
                                if mode == QuickScanMode::CrawlAndAudit {
                                    passive_responses_submitted += 1;
                                    findings_count += run_passive_checks_with_dedup(
                                        Arc::clone(&store), events.clone(), &project_id,
                                        &outcome.exchange.id, attribution.task_id.clone(),
                                        Some(&mut origin_rule_seen),
                                        Some(&mut passive_check_coverage),
                                    ).len() as u32;
                                    if audit_level.includes_active()
                                        && is_active_audit_candidate(store.as_ref(), &outcome.exchange, audit_level, allow_state_changing) {
                                        audit_candidates.push(outcome.exchange.id.clone());
                                    }
                                }
                                let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                                enqueue_candidates(restrict_branch_candidates(extract_links_from_outcome(&response_url, &outcome, false), branch_path_prefix.as_deref(), &target.url),
                                    depth + 1, max_depth, &target.url.host, target.url.port, include_subdomains,
                                    &live_rules, &mut visited, &mut query_counts, &mut queue);
                            }
                            let document_url = run.observation.url.clone();
                            let html = run.observation.html.clone();
                            current_state_id = browser_coverage.observe(
                                run.observation, depth, current_state_id.as_deref(),
                                &run.action);
                            if let Ok(document) = parse_quickscan_target(&document_url) {
                                let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                                enqueue_candidates(restrict_branch_candidates(extract_html_links(&document.url, &html), branch_path_prefix.as_deref(), &target.url), depth + 1,
                                    max_depth, &target.url.host, target.url.port, include_subdomains, &live_rules,
                                    &mut visited, &mut query_counts, &mut queue);
                            }
                            if let Some(ref state_id) = current_state_id {
                                assign_browser_queue_origins(&queue, &mut queue_origins, state_id, max_pages as usize);
                            }
                        }
                        self.update_job(store.as_ref(), &events, &job_id, |job| {
                            job.browser_requests_sent = requests_sent;
                            job.browser_requests_blocked = requests_blocked;
                            job.browser_get_forms_submitted = get_forms_submitted;
                            job.browser_coverage = browser_coverage.clone();
                            job.urls_discovered = visited.len() as u32;
                            job.findings_count = findings_count;
                            job.passive_responses_submitted = passive_responses_submitted;
                            job.passive_check_coverage = passive_check_coverage.clone();
                        });
                    }
                    if allow_state_changing && pause_reason.is_none() {
                        let drain = match dispatch_rendered_post_forms(
                            &mut browser, &context, &mut seen_post_forms,
                            request_limit.saturating_sub(requests_sent),
                            MAX_BROWSER_POST_FORM_SUBMISSIONS.saturating_sub(forms_attempted),
                            &ctrl, &mut cancel_rx,
                        ).await {
                            Ok(drain) => drain,
                            Err(error) => { fatal_error = Some(error); break; }
                        };
                        requests_sent += drain.requests_sent;
                        requests_blocked += drain.requests_blocked;
                        forms_attempted += drain.forms_attempted;
                        if drain.limit_reached {
                            incomplete_reason.get_or_insert_with(||
                                format!("browser request limit of {request_limit} reached"));
                        }
                        if drain.form_limit_reached {
                            incomplete_reason.get_or_insert_with(||
                                format!("browser POST form submission limit of {MAX_BROWSER_POST_FORM_SUBMISSIONS} reached"));
                        }
                        if drain.pause_reason.is_some() { pause_reason = drain.pause_reason; }
                        for run in drain.runs {
                            for (response_url, outcome) in run.outcomes {
                                if outcome.raw_response.is_empty() { continue; }
                                if mode == QuickScanMode::CrawlAndAudit {
                                    passive_responses_submitted += 1;
                                    findings_count += run_passive_checks_with_dedup(
                                        Arc::clone(&store), events.clone(), &project_id,
                                        &outcome.exchange.id, attribution.task_id.clone(),
                                        Some(&mut origin_rule_seen),
                                        Some(&mut passive_check_coverage),
                                    ).len() as u32;
                                    if audit_level.includes_active()
                                        && is_active_audit_candidate(store.as_ref(), &outcome.exchange, audit_level, true) {
                                        audit_candidates.push(outcome.exchange.id.clone());
                                    }
                                }
                                let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                                enqueue_candidates(restrict_branch_candidates(extract_links_from_outcome(&response_url, &outcome, false), branch_path_prefix.as_deref(), &target.url),
                                    depth + 1, max_depth, &target.url.host, target.url.port, include_subdomains,
                                    &live_rules, &mut visited, &mut query_counts, &mut queue);
                            }
                            let document_url = run.observation.url.clone();
                            let html = run.observation.html.clone();
                            current_state_id = browser_coverage.observe(
                                run.observation, depth, current_state_id.as_deref(),
                                &run.action);
                            if let Ok(document) = parse_quickscan_target(&document_url) {
                                let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
                                enqueue_candidates(restrict_branch_candidates(extract_html_links(&document.url, &html), branch_path_prefix.as_deref(), &target.url), depth + 1,
                                    max_depth, &target.url.host, target.url.port, include_subdomains, &live_rules,
                                    &mut visited, &mut query_counts, &mut queue);
                            }
                            if let Some(ref state_id) = current_state_id {
                                assign_browser_queue_origins(&queue, &mut queue_origins, state_id, max_pages as usize);
                            }
                        }
                        self.update_job(store.as_ref(), &events, &job_id, |job| {
                            job.browser_requests_sent = requests_sent;
                            job.browser_requests_blocked = requests_blocked;
                            job.browser_forms_attempted = forms_attempted;
                            job.browser_coverage = browser_coverage.clone();
                            job.urls_discovered = visited.len() as u32;
                            job.findings_count = findings_count;
                            job.passive_responses_submitted = passive_responses_submitted;
                            job.passive_check_coverage = passive_check_coverage.clone();
                        });
                    }
                    if let Some(ref state_id) = current_state_id {
                        assign_browser_queue_origins(&queue, &mut queue_origins, state_id, max_pages as usize);
                    }
                }
            }
            self.update_job(store.as_ref(), &events, &job_id, |job| {
                job.pages_crawled = pages_crawled;
                depth_report.write_to(job);
                job.urls_discovered = visited.len() as u32;
                job.findings_count = findings_count;
                job.passive_responses_submitted = passive_responses_submitted;
                job.passive_check_coverage = passive_check_coverage.clone();
            });
            prioritize_browser_application_urls(&mut queue);
            if pause_reason.is_some() { break; }
        }
        if browser_coverage.truncated {
            incomplete_reason.get_or_insert_with(|| "browser coverage graph limit reached".into());
        }
        browser.shutdown().await;

        if mode == QuickScanMode::CrawlAndAudit && audit_level.includes_active()
            && !ctrl.cancelled.load(Ordering::SeqCst) && pause_reason.is_none() && fatal_error.is_none() {
            self.update_job(store.as_ref(), &events, &job_id, |job| job.phase = "auditing".into());
            let mut audit_requests = 0usize;
            let candidate_count = audit_candidates.len();
            let mut audited_count = 0usize;
            for exchange_id in audit_candidates {
                if audit_requests >= audit_request_limit { break; }
                let result = run_audit_candidate(Arc::clone(&store), events.clone(),
                    ActiveScanRequest { project_id: project_id.clone(), exchange_id,
                        attribution: attribution.clone(), allow_state_changing },
                    audit_level,
                    (audit_request_limit - audit_requests).min(audit_level.per_item_budget()),
                    rate_gate.as_deref(), Some(&ctrl.cancelled), Some(self.oast.as_ref())).await;
                match result {
                    Ok(summary) => {
                        self.record_audit_coverage(store.as_ref(), &events, &job_id, &summary.check_coverage);
                        audit_requests += summary.probes_sent;
                        audited_count += 1;
                        findings_count += summary.findings.len() as u32;
                        self.record_audit_skips(store.as_ref(), &events, &job_id,
                            &summary.check_coverage, &summary.skipped_checks);
                        if summary.incomplete {
                            incomplete_reason.get_or_insert_with(|| "one or more active checks were incomplete".into());
                        }
                        self.update_job(store.as_ref(), &events, &job_id, |job| {
                            job.audit_requests_sent = audit_requests as u32;
                            job.findings_count = findings_count;
                            job.passive_responses_submitted = passive_responses_submitted;
                            job.passive_check_coverage = passive_check_coverage.clone();
                        });
                    }
                    Err(error) => { pause_reason = Some(error); break; }
                }
            }
            if audit_requests >= audit_request_limit && audited_count < candidate_count {
                incomplete_reason.get_or_insert_with(|| format!("audit request limit of {audit_request_limit} reached"));
            }
        }
        let (status, error, finished) = if ctrl.cancelled.load(Ordering::SeqCst) {
            ("cancelled", String::new(), Some(now_ms()))
        } else if let Some(error) = fatal_error {
            ("failed", error, Some(now_ms()))
        } else if let Some(reason) = pause_reason {
            ("paused", reason, None)
        } else if let Some(reason) = page_limit_reason.or(incomplete_reason) {
            ("incomplete", reason, Some(now_ms()))
        } else {
            ("completed", String::new(), Some(now_ms()))
        };
        self.finish_job(store.as_ref(), &events, &job_id, pages_crawled,
            visited.len() as u32, findings_count, status, error, finished);
    }
}

/// Longest gap between published snapshots of a running job. The first update, every
/// status or phase change, and every settled state publish immediately. Other progress
/// coalesces into one trailing snapshot per interval, so the saved report and the event
/// feed can trail the live record by at most this long.
pub const PROGRESS_CHECKPOINT_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);

/// Progress publication work since the runner started: counts and serialized sizes only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct QuickScanProgressStats {
    /// Mutations applied to live job records.
    pub updates: u64,
    /// Durable report writes, including the initial record of each job.
    pub report_saves: u64,
    /// Total serialized size of those writes.
    pub report_bytes: u64,
    /// Job snapshots sent to event subscribers by progress updates.
    pub events: u64,
}

#[derive(Default)]
struct ProgressCounters {
    updates: AtomicU64,
    report_saves: AtomicU64,
    report_bytes: AtomicU64,
    events: AtomicU64,
}

impl ProgressCounters {
    fn saved(&self, bytes: usize) {
        self.report_saves.fetch_add(1, Ordering::Relaxed);
        self.report_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

/// What subscribers and the store last saw of one running job.
#[derive(Default)]
struct ProgressCheckpoint {
    status: String,
    phase: String,
    published_at: Option<tokio::time::Instant>,
    /// The live record is newer than the published snapshot.
    dirty: bool,
    /// A trailing publication task is waiting for the interval to elapse.
    scheduled: bool,
}

impl ProgressCheckpoint {
    fn published(&mut self, job: &QuickScanJobRecord, at: tokio::time::Instant) {
        if self.status != job.status { self.status.clone_from(&job.status); }
        if self.phase != job.phase { self.phase.clone_from(&job.phase); }
        self.published_at = Some(at);
        self.dirty = false;
    }
}

type JobTable = RwLock<HashMap<String, QuickScanJobRecord>>;
type CheckpointTable = Mutex<HashMap<String, ProgressCheckpoint>>;

pub struct QuickScanRunner {
    report_store: OnceLock<Arc<dyn ProjectStore>>,
    // Shared with trailing checkpoint tasks. Lock order: jobs, then checkpoints.
    jobs: Arc<JobTable>,
    checkpoints: Arc<CheckpointTable>,
    progress: Arc<ProgressCounters>,
    checkpoint_interval: std::time::Duration,
    controls: Mutex<HashMap<String, Arc<QuickScanControl>>>,
    oast: Arc<OastManager>,
}

impl QuickScanRunner {
    pub fn new() -> Self {
        Self::with_oast(Arc::new(OastManager::new()))
    }

    pub fn with_oast(oast: Arc<OastManager>) -> Self {
        Self {
            report_store: OnceLock::new(),
            jobs: Arc::new(RwLock::new(HashMap::new())),
            checkpoints: Arc::new(Mutex::new(HashMap::new())),
            progress: Arc::new(ProgressCounters::default()),
            checkpoint_interval: PROGRESS_CHECKPOINT_INTERVAL,
            controls: Mutex::new(HashMap::new()),
            oast,
        }
    }

    /// Measurement hook: a zero interval publishes every update, as releases before
    /// progress checkpoints did.
    #[doc(hidden)]
    pub fn with_progress_interval(mut self, interval: std::time::Duration) -> Self {
        self.checkpoint_interval = interval;
        self
    }

    pub fn progress_stats(&self) -> QuickScanProgressStats {
        QuickScanProgressStats {
            updates: self.progress.updates.load(Ordering::Relaxed),
            report_saves: self.progress.report_saves.load(Ordering::Relaxed),
            report_bytes: self.progress.report_bytes.load(Ordering::Relaxed),
            events: self.progress.events.load(Ordering::Relaxed),
        }
    }

    /// Save coalesced progress that has not reached its checkpoint. A graceful stop calls
    /// this so the next start recovers interrupted jobs from their latest counters.
    pub fn checkpoint_pending_reports(&self) -> usize {
        let Some(store) = self.report_store.get() else {
            return 0;
        };
        let jobs = self.jobs.read().unwrap();
        let checkpoints = self.checkpoints.lock().unwrap();
        let mut saved = 0;
        for job in checkpoints.iter()
            .filter(|(_, checkpoint)| checkpoint.dirty)
            .filter_map(|(id, _)| jobs.get(id))
        {
            match Self::save_report(store.as_ref(), job) {
                Ok(bytes) => {
                    self.progress.saved(bytes);
                    saved += 1;
                }
                Err(error) => tracing::error!(job_id = %job.id, %error, "Could not save crawl report"),
            }
        }
        saved
    }

    /// Bind the durable reader before recovering the daemon's live jobs.
    pub fn restore(&self, store: Arc<dyn ProjectStore>) -> usize {
        self.report_store.get_or_init(|| Arc::clone(&store));
        self.load_and_recover(store.as_ref())
    }

    /// Recover the three state fields without reserializing the rest of a legacy record.
    fn recover_record(
        raw: &mut serde_json::Value,
        project: &str,
        id: Option<&str>,
    ) -> Option<(QuickScanJobRecord, bool)> {
        let mut job = QuickScanJobRecord::deserialize(&*raw).ok()?;
        if job.project_id != project || id.is_some_and(|stored| stored != job.id) {
            return None;
        }
        let interrupted = job.status == "running";
        if interrupted {
            job.status = "interrupted".into();
            job.phase = "interrupted".into();
            raw["status"] = job.status.clone().into();
            raw["phase"] = job.phase.clone().into();
            if job.error_text.is_empty() {
                job.error_text = "interrupted by node restart".into();
                raw["error_text"] = job.error_text.clone().into();
            }
        }
        Some((job, interrupted))
    }

    pub fn load_and_recover(&self, store: &dyn ProjectStore) -> usize {
        let mut recovered = 0;
        let Ok(projects) = store.list_projects() else {
            return 0;
        };
        // A daemon reads completed records on demand. The borrowed-store API also
        // supports standalone callers that have no store handle after recovery.
        let bound = self.report_store.get().is_some();
        for project in projects {
            let rows = store.crawl_reports(&project.id, bound).unwrap_or_else(|error| {
                tracing::error!(%error, "Could not read crawl reports during recovery");
                Vec::new()
            });
            for (id, json) in rows {
                let Ok(mut raw) = serde_json::from_str(&json) else {
                    continue;
                };
                let Some((job, interrupted)) = Self::recover_record(&mut raw, &project.id, Some(&id)) else {
                    continue;
                };
                if interrupted {
                    if let Err(error) =
                        store.save_crawl_report(&project.id, &id, &job.status, &raw.to_string())
                    {
                        tracing::error!(%id, %error, "Could not persist interrupted crawl report");
                        self.jobs.write().unwrap().insert(id, job);
                        continue;
                    }
                    recovered += 1;
                    Self::sync_job_tasks(store, &job);
                }
                if !bound {
                    self.jobs.write().unwrap().insert(id, job);
                }
            }
            let key = spidertron_store::quickscan_jobs_key(&project.id);
            let Some(json) = store.get_meta(&key).ok().flatten() else {
                continue;
            };
            let Ok(mut records) = serde_json::from_str::<Vec<serde_json::Value>>(&json) else {
                continue;
            };
            let mut interrupted = Vec::new();
            for raw in &mut records {
                if let Some((job, changed)) = Self::recover_record(raw, &project.id, None) {
                    if !bound {
                        self.jobs.write().unwrap().insert(job.id.clone(), job.clone());
                    }
                    if changed {
                        Self::sync_job_tasks(store, &job);
                        interrupted.push(job);
                    }
                }
            }
            if !interrupted.is_empty() {
                let updated = serde_json::Value::Array(records).to_string();
                match store.set_meta(&key, &updated) {
                    Ok(()) => recovered += interrupted.len(),
                    Err(error) => {
                        tracing::error!(%error, "Could not persist interrupted legacy crawl reports");
                        let mut jobs = self.jobs.write().unwrap();
                        for job in interrupted {
                            jobs.insert(job.id.clone(), job);
                        }
                    }
                }
            }
        }
        recovered
    }

    /// Returns the serialized size of the saved report.
    fn save_report(store: &dyn ProjectStore, job: &QuickScanJobRecord) -> Result<usize, String> {
        let json = serde_json::to_string(job).map_err(|e| e.to_string())?;
        store
            .save_crawl_report_at(&job.project_id, &job.id, &job.status, job.created_at_ms, &json)
            .map_err(|e| e.to_string())?;
        Ok(json.len())
    }

    fn register_job(&self, store: &Arc<dyn ProjectStore>, job: &QuickScanJobRecord) -> Result<(), String> {
        self.report_store.get_or_init(|| Arc::clone(store));
        self.progress.saved(Self::save_report(store.as_ref(), job)?);
        self.jobs.write().unwrap().insert(job.id.clone(), job.clone());
        self.prune_old_jobs();
        Ok(())
    }

    fn legacy_reports(store: &dyn ProjectStore, project: &str) -> Result<Vec<QuickScanJobRecord>, String> {
        let json = store
            .get_meta(&spidertron_store::quickscan_jobs_key(project))
            .map_err(|e| e.to_string())?;
        let records = json
            .and_then(|raw| serde_json::from_str::<Vec<serde_json::Value>>(&raw).ok())
            .unwrap_or_default();
        Ok(records
            .into_iter()
            .filter_map(|raw| serde_json::from_value::<QuickScanJobRecord>(raw).ok())
            .filter(|job| job.project_id == project)
            .collect())
    }

    pub fn saved_jobs(&self, project: &str) -> Result<Vec<QuickScanJobRecord>, String> {
        self.project_jobs(project, None)
    }

    pub fn recent_jobs(&self, project: &str, count: usize) -> Result<Vec<QuickScanJobRecord>, String> {
        self.project_jobs(project, Some(count))
    }

    fn project_jobs(&self, project: &str, recent: Option<usize>) -> Result<Vec<QuickScanJobRecord>, String> {
        let mut jobs = HashMap::new();
        if let Some(store) = self.report_store.get() {
            for job in Self::legacy_reports(store.as_ref(), project)? {
                jobs.insert(job.id.clone(), job);
            }
            let mut add_row = |(id, json): (String, String)| {
                if let Ok(job) = serde_json::from_str::<QuickScanJobRecord>(&json) {
                    if job.id == id && job.project_id == project {
                        jobs.insert(id, job);
                        return true;
                    }
                }
                false
            };
            if let Some(limit) = recent {
                let mut offset = 0;
                let mut valid = 0;
                while valid < limit {
                    let rows = store.recent_crawl_reports(project, limit as i64, offset)
                        .map_err(|e| e.to_string())?;
                    let read = rows.len();
                    for row in rows {
                        valid += usize::from(add_row(row));
                    }
                    if read < limit {
                        break;
                    }
                    offset += read as i64;
                }
                for row in store.crawl_reports(project, true).map_err(|e| e.to_string())? {
                    add_row(row);
                }
            } else {
                for row in store.crawl_reports(project, false).map_err(|e| e.to_string())? {
                    add_row(row);
                }
            }
        }
        for job in self
            .jobs
            .read()
            .unwrap()
            .values()
            .filter(|j| j.project_id == project)
        {
            jobs.insert(job.id.clone(), job.clone());
        }
        let mut out: Vec<_> = jobs.into_values().collect();
        out.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| b.id.cmp(&a.id))
        });
        if let Some(limit) = recent {
            // A long-running job must remain visible and cancellable after newer jobs finish.
            let mut index = 0;
            out.retain(|job| {
                index += 1;
                index <= limit || job.status == "running"
            });
        }
        Ok(out)
    }

    pub fn list_jobs(&self, project: &str) -> Vec<QuickScanJobRecord> {
        self.saved_jobs(project).unwrap_or_else(|error| {
            tracing::error!(%error, "Could not list crawl reports");
            Vec::new()
        })
    }

    pub fn saved_node_reports(
        &self,
        project_id: &str,
        node_id: &str,
    ) -> Result<Vec<NodeReportSummary>, String> {
        let jobs = self.saved_jobs(project_id)?;
        let reports = jobs
            .iter()
            .filter(|job| match job.operation {
                QuickScanOperation::SelectedAudit => job.selected_node_id.as_deref() == Some(node_id),
                QuickScanOperation::Crawl => {
                    // Older branch jobs store the original origin and selected path separately.
                    // A domain Quickscan belongs to the origin's host row even with a non-root seed.
                    parse_quickscan_target(&job.seed_url).is_ok_and(|seed| {
                        let path = job.branch_path_prefix.as_deref().unwrap_or("/");
                        format!("{}{path}", seed.url.origin_key()) == node_id
                    })
                }
            })
            .map(|job| NodeReportSummary {
                id: job.id.clone(),
                created_at_ms: job.created_at_ms,
                operation: job.operation,
                mode: job.mode,
                engine: job.engine,
                branch_crawl: job.branch_path_prefix.is_some() && job.operation == QuickScanOperation::Crawl,
                audit_level: job.audit_level,
                status: job.status.clone(),
                findings_count: job.findings_count,
            })
            .collect();
        Ok(reports)
    }

    pub fn list_node_reports(&self, project: &str, node: &str) -> Vec<NodeReportSummary> {
        self.saved_node_reports(project, node).unwrap_or_else(|error| {
            tracing::error!(%error, "Could not list Site Map reports");
            Vec::new()
        })
    }

    pub fn saved_job(&self, project: &str, id: &str) -> Result<Option<QuickScanJobRecord>, String> {
        if let Some(job) = self
            .jobs
            .read()
            .unwrap()
            .get(id)
            .filter(|job| job.project_id == project)
        {
            return Ok(Some(job.clone()));
        }
        let Some(store) = self.report_store.get() else {
            return Ok(None);
        };
        if let Some(json) = store.crawl_report(project, id).map_err(|e| e.to_string())? {
            return Ok(serde_json::from_str::<QuickScanJobRecord>(&json)
                .ok()
                .filter(|job| job.id == id && job.project_id == project));
        }
        Ok(Self::legacy_reports(store.as_ref(), project)?
            .into_iter()
            .find(|job| job.id == id))
    }

    pub fn get_job(&self, project: &str, id: &str) -> Option<QuickScanJobRecord> {
        self.saved_job(project, id).unwrap_or_else(|error| {
            tracing::error!(%error, "Could not read crawl report");
            None
        })
    }

    pub fn cancel(&self, project_id: &str, job_id: &str) -> Result<QuickScanJobRecord, String> {
        let existing = self
            .get_job(project_id, job_id)
            .ok_or_else(|| format!("quickscan job {job_id} not found"))?;
        if let Ok(guard) = self.controls.lock() {
            if let Some(ctrl) = guard.get(job_id) {
                ctrl.cancelled.store(true, Ordering::SeqCst);
                let _ = ctrl.cancel_tx.send(true);
            }
        }
        Ok(existing)
    }

    /// Apply one mutation to the live record, which the read API always serves. The first
    /// update, a status or phase change, and a settled state publish at once. Other
    /// progress waits for the job's next checkpoint.
    fn update_job(
        &self,
        store: &dyn ProjectStore,
        events: &broadcast::Sender<NodeEvent>,
        job_id: &str,
        mutate: impl FnOnce(&mut QuickScanJobRecord),
    ) {
        self.update_job_at(store, events, job_id, tokio::time::Instant::now(), mutate);
    }

    fn update_job_at(
        &self,
        store: &dyn ProjectStore,
        events: &broadcast::Sender<NodeEvent>,
        job_id: &str,
        now: tokio::time::Instant,
        mutate: impl FnOnce(&mut QuickScanJobRecord),
    ) {
        let mut jobs = self.jobs.write().unwrap();
        let Some(job) = jobs.get_mut(job_id) else {
            return;
        };
        mutate(job);
        self.progress.updates.fetch_add(1, Ordering::Relaxed);
        let mut checkpoints = self.checkpoints.lock().unwrap();
        if job.finished_at_ms.is_some() || job.status != "running" {
            checkpoints.remove(job_id);
            Self::publish_snapshot(store, events, &self.progress, job);
            return;
        }
        if !checkpoints.contains_key(job_id) {
            checkpoints.insert(job_id.to_string(), ProgressCheckpoint::default());
        }
        let Some(checkpoint) = checkpoints.get_mut(job_id) else {
            return;
        };
        let unchanged = checkpoint.status == job.status && checkpoint.phase == job.phase;
        let pending = checkpoint.published_at
            .map(|at| at + self.checkpoint_interval)
            .filter(|due| unchanged && now < *due);
        if let Some(due) = pending {
            checkpoint.dirty = true;
            if checkpoint.scheduled {
                return;
            }
            if self.schedule_trailing_checkpoint(store, events, job_id, due) {
                checkpoint.scheduled = true;
                return;
            }
            // No runtime, or a caller-owned store: publish now so progress is never left unsaved.
        }
        Self::publish_snapshot(store, events, &self.progress, job);
        checkpoint.published(job, now);
    }

    /// Save and broadcast one snapshot. Callers hold the job table lock, so snapshots of a
    /// job reach the store and subscribers in mutation order and an older snapshot cannot
    /// replace a terminal result.
    fn publish_snapshot(
        store: &dyn ProjectStore,
        events: &broadcast::Sender<NodeEvent>,
        progress: &ProgressCounters,
        job: &mut QuickScanJobRecord,
    ) {
        match Self::save_report(store, job) {
            Ok(bytes) => progress.saved(bytes),
            Err(error) => {
                tracing::error!(job_id = %job.id, %error, "Could not save crawl report");
                if job.finished_at_ms.is_some() {
                    if job.status == "completed" {
                        job.status = "incomplete".into();
                        job.phase = job.status.clone();
                    }
                    let detail = format!("Failed to save crawl report: {error}");
                    if !job.error_text.is_empty() { job.error_text.push(' '); }
                    job.error_text.push_str(&detail);
                    match Self::save_report(store, job) {
                        Ok(bytes) => progress.saved(bytes),
                        Err(error) => tracing::error!(job_id = %job.id, %error, "Could not persist failed report write"),
                    }
                }
            }
        }
        Self::sync_job_tasks(store, job);
        progress.events.fetch_add(1, Ordering::Relaxed);
        let _ = events.send(NodeEvent::QuickScanUpdated(job.clone()));
    }

    /// Keep the project's task list in step with a job: one task for its crawl and one
    /// for its audit, so the work shows up in Tasks and moves through open, in_progress
    /// and a final status. A failed task write is logged and never stops the job.
    fn sync_job_tasks(store: &dyn ProjectStore, job: &QuickScanJobRecord) {
        for task in job_tasks(job) {
            let result = match store.get_task(&job.project_id, &task.id) {
                Ok(Some(saved)) => {
                    // The crawl task is done once the job has moved on to auditing; a later
                    // job outcome belongs to the audit task.
                    let status = if saved.status == "done" && task.id.ends_with("-crawl") { "done" } else { task.status.as_str() };
                    if saved.status == status && saved.description == task.description {
                        continue;
                    }
                    store.update_task(&job.project_id, &task.id, Some(status), None, None, Some(&task.description), None).map(|_| ())
                }
                Ok(None) => store.create_task(&task).map(|_| ()),
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                tracing::warn!(job_id = %job.id, task_id = %task.id, %error, "Could not update the task for a scan job");
            }
        }
    }

    /// Start the task that publishes coalesced progress once the interval has elapsed. It
    /// needs a runtime and the runner's own store handle. Without either the caller
    /// publishes immediately.
    fn schedule_trailing_checkpoint(
        &self,
        store: &dyn ProjectStore,
        events: &broadcast::Sender<NodeEvent>,
        job_id: &str,
        due: tokio::time::Instant,
    ) -> bool {
        let Some(shared) = self.report_store.get()
            .filter(|shared| std::ptr::addr_eq(Arc::as_ptr(shared), store as *const dyn ProjectStore))
        else {
            return false;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return false;
        };
        // Weak handles, so a waiting task never keeps the job table or the store open
        // after the runner has gone.
        let jobs = Arc::downgrade(&self.jobs);
        let checkpoints = Arc::downgrade(&self.checkpoints);
        let progress = Arc::downgrade(&self.progress);
        let (store, events, job_id) = (Arc::downgrade(shared), events.clone(), job_id.to_string());
        let interval = self.checkpoint_interval;
        runtime.spawn(async move {
            let mut due = due;
            loop {
                tokio::time::sleep_until(due).await;
                let (Some(jobs), Some(checkpoints), Some(progress), Some(store)) =
                    (jobs.upgrade(), checkpoints.upgrade(), progress.upgrade(), store.upgrade())
                else {
                    return;
                };
                match Self::publish_trailing_checkpoint(
                    &jobs, &checkpoints, &progress, store.as_ref(), &events, &job_id, interval,
                    tokio::time::Instant::now(),
                ) {
                    Some(later) => due = later,
                    None => return,
                }
            }
        });
        true
    }

    /// Publish the live record if it is still newer than its last snapshot. Returns a later
    /// deadline when a status or phase change has published since the task was scheduled.
    #[allow(clippy::too_many_arguments)]
    fn publish_trailing_checkpoint(
        jobs: &JobTable,
        checkpoints: &CheckpointTable,
        progress: &ProgressCounters,
        store: &dyn ProjectStore,
        events: &broadcast::Sender<NodeEvent>,
        job_id: &str,
        interval: std::time::Duration,
        now: tokio::time::Instant,
    ) -> Option<tokio::time::Instant> {
        let mut jobs = jobs.write().unwrap();
        let mut checkpoints = checkpoints.lock().unwrap();
        // A settled job dropped its checkpoint when it published its final snapshot.
        let checkpoint = checkpoints.get_mut(job_id)?;
        let due = checkpoint.published_at.map(|at| at + interval).filter(|due| now < *due);
        if checkpoint.dirty && due.is_some() {
            return due;
        }
        checkpoint.scheduled = false;
        if checkpoint.dirty {
            if let Some(job) = jobs.get_mut(job_id) {
                Self::publish_snapshot(store, events, progress, job);
                checkpoint.published(job, now);
            }
        }
        None
    }

    fn record_audit_skips(
        &self,
        store: &dyn ProjectStore,
        events: &broadcast::Sender<NodeEvent>,
        job_id: &str,
        coverage: &[ActiveCheckCoverage],
        reasons: &[String],
    ) {
        let skipped = coverage.iter().filter(|check|
            check.status != crate::scanner_registry::CheckCoverageStatus::Completed).count() as u32;
        if skipped == 0 { return; }
        self.update_job(store, events, job_id, |job| {
            job.audit_checks_skipped = job.audit_checks_skipped.saturating_add(skipped);
            for reason in reasons.iter().cloned().chain(coverage.iter().filter(|check|
                check.status != crate::scanner_registry::CheckCoverageStatus::Completed)
                .filter_map(|check| check.reason.as_ref().map(|reason|
                    format!("{}: {reason}", check.check_id)))) {
                if job.audit_skip_reasons.len() >= 10 { break; }
                if !job.audit_skip_reasons.contains(&reason) {
                    job.audit_skip_reasons.push(reason);
                }
            }
        });
    }

    fn record_audit_coverage(
        &self,
        store: &dyn ProjectStore,
        events: &broadcast::Sender<NodeEvent>,
        job_id: &str,
        coverage: &[ActiveCheckCoverage],
    ) {
        if coverage.is_empty() { return; }
        self.update_job(store, events, job_id, |job| {
            job.audit_check_coverage.extend_from_slice(coverage);
        });
    }

    fn prune_old_jobs(&self) {
        let mut guard = self.jobs.write().unwrap();
        if guard.len() <= 100 {
            return;
        }
        let mut completed: Vec<(String, i64)> = guard
            .values()
            .filter(|j| j.status != "running")
            .map(|j| (j.id.clone(), j.created_at_ms))
            .collect();
        completed.sort_by_key(|(_, ts)| *ts);
        let to_drop = guard.len().saturating_sub(100);
        for (id, _) in completed.into_iter().take(to_drop) {
            guard.remove(&id);
        }
    }

    /// Audit a snapshot of recorded traffic under one Site Map node. This never
    /// adds scope or crawls new URLs; active probes still require live scope.
    pub fn start_selected_audit(
        self: &Arc<Self>,
        store: Arc<dyn ProjectStore>,
        events: broadcast::Sender<NodeEvent>,
        req: StartSelectedAuditRequest,
    ) -> Result<QuickScanJobRecord, String> {
        validate_audit_request_limit(req.max_audit_requests)?;
        if !(1..=MAX_SELECTED_AUDIT_ITEMS).contains(&req.max_audit_items) {
            return Err(format!("max_audit_items must be between 1 and {MAX_SELECTED_AUDIT_ITEMS}"));
        }
        if let Some(rate) = req.requests_per_second {
            if !rate.is_finite() || !(0.1..=100.0).contains(&rate) {
                return Err("requests_per_second must be between 0.1 and 100".into());
            }
        }
        let rules = store
            .list_scope_rules(&req.project_id)
            .map_err(|e| e.to_string())?;
        let mut seen = HashSet::new();
        let mut candidates = Vec::new();
        let mut truncated = false;
        let mut before_sequence = None;
        let mut records_without_status = 0u32;
        let mut records_without_response_bytes = 0u32;
        loop {
            let page = store
                .list_origin_exchange_summaries_page(
                    &req.project_id, &req.target.scheme, &req.target.host,
                    req.target.port, before_sequence, SELECTED_AUDIT_PAGE_SIZE,
                )
                .map_err(|e| e.to_string())?;
            let page_len = page.len();
            for exchange in page {
                before_sequence = Some(exchange.sequence_num);
                if !matches_selected_audit_target(&exchange, &req.target)
                    || exchange.is_websocket
                    || exchange.source == TrafficSource::Scanner
                    || !is_in_scope(
                        &rules,
                        &exchange.scheme,
                        &exchange.host,
                        exchange.port,
                        &exchange.path,
                        false,
                    )
                {
                    continue;
                }
                if exchange.status_code.is_none() {
                    records_without_status = records_without_status.saturating_add(1);
                    continue;
                }
                if req.audit_level == AuditLevel::Passive && exchange.resp_len == 0 {
                    records_without_response_bytes = records_without_response_bytes.saturating_add(1);
                    continue;
                }
                let key = (exchange.method.clone(), exchange.path.clone(), exchange.query.clone());
                if !seen.insert(key) {
                    continue;
                }
                if candidates.len() == req.max_audit_items as usize {
                    truncated = true;
                    break;
                }
                candidates.push(exchange);
            }
            if truncated || page_len < SELECTED_AUDIT_PAGE_SIZE { break; }
        }
        if candidates.is_empty() {
            if records_without_response_bytes > 0 {
                return Err(format!(
                    "No inspectable HTTP responses among the in-scope request records examined: {records_without_response_bytes} with a status but no captured response bytes, {records_without_status} without an HTTP status"
                ));
            }
            if records_without_status > 0 {
                return Err(format!(
                    "No recorded HTTP response status for any of the {records_without_status} in-scope request records examined under this Site Map node"
                ));
            }
            return Err("no eligible in-scope recorded exchanges under this Site Map node".into());
        }

        let job_id = new_id();
        let initial = QuickScanJobRecord {
            id: job_id.clone(),
            project_id: req.project_id.clone(),
            target_input: req.target.node_id.clone(),
            seed_url: req.target.node_id.clone(),
            branch_path_prefix: None,
            branch_start_url_count: None,
            host: req.target.host.clone(),
            scope_rule_ids: Vec::new(),
            scope_added: false,
            status: "running".into(),
            phase: "auditing".into(),
            max_pages: 0,
            max_audit_requests: req.max_audit_requests,
            max_depth: 0,
            engine: CrawlEngine::Static,
            allow_state_changing: req.allow_state_changing,
            browser_requests_sent: 0,
            browser_requests_blocked: 0,
            browser_tabs_activated: 0,
            browser_get_forms_submitted: 0,
            browser_forms_attempted: 0,
            browser_coverage: BrowserCoverageGraph::default(),
            operation: QuickScanOperation::SelectedAudit,
            selected_node_id: Some(req.target.node_id.clone()),
            audit_items_total: candidates.len() as u32,
            selected_records_without_status: records_without_status,
            selected_records_without_response_bytes: records_without_response_bytes,
            max_audit_items: req.max_audit_items,
            audit_items_done: 0,
            audit_items_skipped: 0,
            mode: QuickScanMode::CrawlAndAudit,
            audit_level: req.audit_level,
            requests_per_second: req.requests_per_second,
            audit_requests_sent: 0,
            audit_checks_skipped: 0,
            audit_check_coverage: Vec::new(),
            audit_skip_reasons: Vec::new(),
            pages_crawled: 0,
            metadata_responses: None,
            security_metadata_samples: None,
            navigation_responses_missing: None,
            metadata_responses_missing: None,
            depth_reached: 0,
            pages_by_depth: Vec::new(),
            page_samples_by_depth: Vec::new(),
            indexed_pages_by_depth: None,
            http_status_counts_by_depth: Vec::new(),
            urls_discovered: 0,
            findings_count: 0,
            passive_responses_submitted: 0,
            passive_check_coverage: Vec::new(),
            current_url: req.target.node_id.clone(),
            error_text: String::new(),
            actor_name: req.attribution.actor_name.clone(),
            actor_kind: req.attribution.actor_kind.clone(),
            task_id: req.attribution.task_id.clone(),
            created_at_ms: now_ms(),
            finished_at_ms: None,
        };
        self.register_job(&store, &initial)?;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let ctrl = Arc::new(QuickScanControl {
            cancelled: AtomicBool::new(false),
            cancel_tx,
        });
        self.controls.lock().unwrap().insert(job_id.clone(), Arc::clone(&ctrl));
        let _ = events.send(NodeEvent::QuickScanUpdated(initial.clone()));

        let runner = Arc::clone(self);
        tokio::spawn(async move {
            runner
                .execute_selected_audit(store, events, job_id, req, candidates, truncated, ctrl, cancel_rx)
                .await;
        });
        Ok(initial)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_selected_audit(
        self: Arc<Self>,
        store: Arc<dyn ProjectStore>,
        events: broadcast::Sender<NodeEvent>,
        job_id: String,
        req: StartSelectedAuditRequest,
        candidates: Vec<ExchangeSummary>,
        truncated: bool,
        ctrl: Arc<QuickScanControl>,
        _cancel_rx: watch::Receiver<bool>,
    ) {
        let mut origin_rule_seen = HashSet::new();
        let mut findings_count = 0u32;
        let mut passive_responses_submitted = 0u32;
        let mut passive_check_coverage = Vec::new();
        let mut items_done = 0u32;
        let mut items_skipped = 0u32;
        let mut active_candidates = Vec::new();
        for exchange in &candidates {
            if ctrl.cancelled.load(Ordering::SeqCst) {
                break;
            }
            let rules = store.list_scope_rules(&req.project_id).unwrap_or_default();
            if !is_in_scope(
                &rules,
                &exchange.scheme,
                &exchange.host,
                exchange.port,
                &exchange.path,
                false,
            ) {
                items_skipped += 1;
                continue;
            }
            passive_responses_submitted += 1;
            findings_count += run_passive_checks_with_dedup(
                Arc::clone(&store),
                events.clone(),
                &req.project_id,
                &exchange.id,
                req.attribution.task_id.clone(),
                Some(&mut origin_rule_seen),
                Some(&mut passive_check_coverage),
            )
            .len() as u32;
            items_done += 1;
            let active_eligible = req.audit_level.includes_active()
                && is_active_audit_candidate(store.as_ref(), exchange, req.audit_level, req.allow_state_changing);
            let post_skip = if req.audit_level.includes_active()
                && exchange.method.eq_ignore_ascii_case("POST")
                && !req.allow_state_changing {
                Some("recorded POST form/JSON active probes require Audit POST inputs opt-in")
            } else if req.audit_level.includes_active()
                && exchange.method.eq_ignore_ascii_case("POST")
                && !active_eligible {
                Some("recorded POST is not a bounded URL-encoded form or JSON string body with an eligible response")
            } else { None };
            if active_eligible {
                active_candidates.push((exchange.id.clone(), exchange_url(exchange)));
            }
            self.update_job(store.as_ref(), &events, &job_id, |job| {
                job.audit_items_done = items_done;
                job.audit_items_skipped = items_skipped;
                job.findings_count = findings_count;
                job.passive_responses_submitted = passive_responses_submitted;
                job.passive_check_coverage = passive_check_coverage.clone();
                job.current_url = exchange_url(exchange);
                if let Some(reason) = post_skip {
                    job.audit_checks_skipped = job.audit_checks_skipped.saturating_add(1);
                    if !job.audit_skip_reasons.iter().any(|existing| existing == reason)
                        && job.audit_skip_reasons.len() < 10 {
                        job.audit_skip_reasons.push(reason.into());
                    }
                }
            });
            tokio::task::yield_now().await;
        }
        self.update_job(store.as_ref(), &events, &job_id, |job| {
            job.audit_items_done = items_done;
            job.audit_items_skipped = items_skipped;
        });

        let rate_gate = req
            .requests_per_second
            .map(|rate| RequestRateGate::new(rate));
        let mut audit_requests_sent = 0usize;
        let active_count = active_candidates.len();
        let mut active_done = 0usize;
        let mut pause_reason = None;
        let mut coverage_incomplete = false;
        for (exchange_id, url) in active_candidates {
            if ctrl.cancelled.load(Ordering::SeqCst)
                || audit_requests_sent >= req.max_audit_requests as usize
            {
                break;
            }
            self.update_job(store.as_ref(), &events, &job_id, |job| {
                job.current_url = url;
            });
            let result = run_audit_candidate(
                Arc::clone(&store),
                events.clone(),
                ActiveScanRequest {
                    project_id: req.project_id.clone(),
                    exchange_id,
                    attribution: req.attribution.clone(),
                    allow_state_changing: req.allow_state_changing,
                },
                req.audit_level,
                (req.max_audit_requests as usize - audit_requests_sent).min(req.audit_level.per_item_budget()),
                rate_gate.as_ref(),
                Some(&ctrl.cancelled),
                Some(self.oast.as_ref()),
            )
            .await;
            match result {
                Ok(summary) if summary.probes_sent > 0 => {
                    self.record_audit_coverage(store.as_ref(), &events, &job_id, &summary.check_coverage);
                    audit_requests_sent += summary.probes_sent;
                    active_done += 1;
                    findings_count += summary.findings.len() as u32;
                    self.record_audit_skips(store.as_ref(), &events, &job_id,
                        &summary.check_coverage, &summary.skipped_checks);
                    coverage_incomplete |= summary.incomplete;
                    self.update_job(store.as_ref(), &events, &job_id, |job| {
                        job.audit_requests_sent = audit_requests_sent as u32;
                        job.findings_count = findings_count;
                        job.passive_responses_submitted = passive_responses_submitted;
                        job.passive_check_coverage = passive_check_coverage.clone();
                    });
                }
                Ok(summary) => {
                    self.record_audit_coverage(store.as_ref(), &events, &job_id, &summary.check_coverage);
                    self.record_audit_skips(store.as_ref(), &events, &job_id,
                        &summary.check_coverage, &summary.skipped_checks);
                    pause_reason = Some("audit stopped by live scope or resource budget".into());
                    break;
                }
                Err(error) => {
                    pause_reason = Some(error);
                    break;
                }
            }
        }
        let mut incomplete_reasons = Vec::new();
        if truncated {
            incomplete_reasons.push(format!("selected audit limited to {} recorded exchanges", req.max_audit_items));
        }
        if audit_requests_sent >= req.max_audit_requests as usize && active_done < active_count {
            incomplete_reasons.push(format!("audit request limit of {} reached", req.max_audit_requests));
        }
        if items_skipped > 0 {
            incomplete_reasons.push(format!("{items_skipped} exchange(s) skipped after scope changed"));
        }
        if coverage_incomplete {
            incomplete_reasons.push("one or more active checks were incomplete".into());
        }
        let (status, error_text, finished_at_ms) = if ctrl.cancelled.load(Ordering::SeqCst) {
            ("cancelled", String::new(), Some(now_ms()))
        } else if let Some(reason) = pause_reason {
            ("paused", reason, None)
        } else if !incomplete_reasons.is_empty() {
            ("incomplete", incomplete_reasons.join("; "), Some(now_ms()))
        } else {
            ("completed", String::new(), Some(now_ms()))
        };
        self.finish_job(
            store.as_ref(), &events, &job_id, 0, 0, findings_count,
            status, error_text, finished_at_ms,
        );
    }

    /// Parse domain/URL, ensure explicit project Include scope (respecting existing Excludes),
    /// and launch a bounded raw-wire crawl + basic passive security check job honoring live scope
    /// rules and shared resource pools.
    pub fn start_job(
        self: &Arc<Self>,
        store: Arc<dyn ProjectStore>,
        events: broadcast::Sender<NodeEvent>,
        req: StartQuickScanRequest,
    ) -> Result<QuickScanJobRecord, String> {
        let target = parse_quickscan_target(&req.target)?;
        let branch_path_prefix = if let Some(prefix) = req.branch_path_prefix.as_deref() {
            let normalized = spidertron_core::sitemap::normalize_sitemap_path(prefix);
            if prefix != normalized || !path_matches_prefix(&target.url.path, prefix) {
                return Err("branch_path_prefix must be a canonical ancestor of the seed URL".into());
            }
            Some(normalized)
        } else { None };
        if branch_path_prefix.is_some() && req.allow_state_changing {
            return Err("Site Map branch crawling supports GET seeds only".into());
        }
        if !req.additional_seed_urls.is_empty() && branch_path_prefix.is_none() {
            return Err("additional crawl seeds require a Site Map branch".into());
        }
        // A page limit of zero means none. Depth, scope, the branch gate and cancellation
        // still bound the crawl.
        let max_pages = if req.max_pages == 0 { UNLIMITED_CRAWL_PAGES } else { req.max_pages };
        if req.max_pages != 0 && req.additional_seed_urls.len() > req.max_pages as usize + 1 {
            return Err("too many additional crawl seeds for the page budget".into());
        }
        let mut additional_seeds = Vec::new();
        for raw in &req.additional_seed_urls {
            let seed = parse_quickscan_target(raw)?.url;
            if branch_path_prefix.as_deref().is_none_or(|prefix| path_matches_prefix(&seed.path, prefix))
                && seed.origin_key() == target.url.origin_key() {
                additional_seeds.push(seed);
            } else {
                return Err("additional crawl seeds must stay on the selected branch origin".into());
            }
        }
        let audit_request_limit = validate_audit_request_limit(req.max_audit_requests)?;
        let max_depth = validate_crawl_depth(req.max_depth)?;
        let concurrency = req.concurrency.clamp(1, 16);
        let delay_ms = req.delay_ms.min(5000);
        if let Some(rate) = req.requests_per_second {
            if !rate.is_finite() || !(0.1..=100.0).contains(&rate) {
                return Err("requests_per_second must be between 0.1 and 100".into());
            }
        }

        // Inspect existing scope rules: never override an explicit Exclude rule.
        let existing_rules = store
            .list_scope_rules(&req.project_id)
            .map_err(|e| e.to_string())?;
        let explicitly_excluded = existing_rules.iter().any(|r| {
            r.enabled
                && r.rule_type == ScopeRuleType::Exclude
                && r.matches(
                    &target.url.scheme,
                    &target.url.host,
                    target.url.port,
                    &target.url.path,
                )
        });
        if explicitly_excluded {
            return Err(format!(
                "quickscan refused: {} is excluded by an active project scope rule",
                target.url.display_url()
            ));
        }

        let mut scope_rule_ids = Vec::new();
        let already_included = is_in_scope(
            &existing_rules,
            &target.url.scheme,
            &target.url.host,
            target.url.port,
            &target.url.path,
            false,
        );

        // A confined agent cannot widen the scope it is confined to by starting a scan.
        let confined = req.attribution.actor_kind == spidertron_core::attribution::ActorKind::Agent
            && crate::agent_scope::agent_scope_enforced(store.as_ref(), &req.project_id);
        if confined && !already_included {
            return Err(format!(
                "agent scope enforcement: {} is outside this project's scope and agents are confined to it",
                target.url.display_url()
            ));
        }

        if !already_included {
            let rule = ScopeRule {
                id: new_id(),
                project_id: req.project_id.clone(),
                rule_type: ScopeRuleType::Include,
                scheme: None,
                host_pattern: target.url.host.clone(),
                port: None,
                path_pattern: None,
                is_regex: false,
                enabled: true,
                priority: 0,
            };
            let saved = store
                .upsert_scope_rule(&rule, &req.attribution.actor_name)
                .map_err(|e| e.to_string())?;
            scope_rule_ids.push(saved.id);
        }

        // Treat the apex and its www hostname as one target when a site redirects
        // between them. An explicit Exclude always takes precedence.
        let canonical_host = target
            .url
            .host
            .strip_prefix("www.")
            .map(str::to_string)
            .or_else(|| {
                (target.url.host.contains('.') && target.url.host.parse::<IpAddr>().is_err())
                    .then(|| format!("www.{}", target.url.host))
            });
        if let Some(host) = canonical_host {
            let excluded = existing_rules.iter().any(|rule| {
                rule.enabled
                    && rule.rule_type == ScopeRuleType::Exclude
                    && rule.matches(&target.url.scheme, &host, target.url.port, &target.url.path)
            });
            let included = is_in_scope(
                &existing_rules,
                &target.url.scheme,
                &host,
                target.url.port,
                &target.url.path,
                false,
            );
            if !excluded && !included {
                let rule = ScopeRule {
                    id: new_id(),
                    project_id: req.project_id.clone(),
                    rule_type: ScopeRuleType::Include,
                    scheme: None,
                    host_pattern: host,
                    port: None,
                    path_pattern: None,
                    is_regex: false,
                    enabled: true,
                    priority: 0,
                };
                let saved = store
                    .upsert_scope_rule(&rule, &req.attribution.actor_name)
                    .map_err(|e| e.to_string())?;
                scope_rule_ids.push(saved.id);
            }
        }

        if req.include_subdomains && target.url.host.parse::<IpAddr>().is_err() {
            let sub_pat = format!("*.{}", target.url.host);
            let already_has_sub = existing_rules.iter().any(|r| {
                r.enabled
                    && r.rule_type == ScopeRuleType::Include
                    && !r.is_regex
                    && r.host_pattern.eq_ignore_ascii_case(&sub_pat)
                    && r.path_pattern.as_deref().unwrap_or("").is_empty()
            });
            if !already_has_sub {
                let sub_rule = ScopeRule {
                    id: new_id(),
                    project_id: req.project_id.clone(),
                    rule_type: ScopeRuleType::Include,
                    scheme: None,
                    host_pattern: sub_pat,
                    port: None,
                    path_pattern: None,
                    is_regex: false,
                    enabled: true,
                    priority: 0,
                };
                let saved = store
                    .upsert_scope_rule(&sub_rule, &req.attribution.actor_name)
                    .map_err(|e| e.to_string())?;
                scope_rule_ids.push(saved.id);
            }
        }

        let job_id = new_id();
        let initial = QuickScanJobRecord {
            id: job_id.clone(),
            project_id: req.project_id.clone(),
            target_input: req.target.trim().to_string(),
            seed_url: target.url.display_url(),
            branch_path_prefix: branch_path_prefix.clone(),
            branch_start_url_count: branch_path_prefix.as_ref().map(|_| {
                std::iter::once(&target.url).chain(&additional_seeds).collect::<HashSet<_>>().len() as u32
            }),
            host: target.url.host.clone(),
            scope_added: !scope_rule_ids.is_empty(),
            scope_rule_ids,
            status: "running".into(),
            phase: "crawling".into(),
            max_pages: req.max_pages,
            max_audit_requests: req.max_audit_requests,
            max_depth,
            engine: req.engine,
            allow_state_changing: req.allow_state_changing,
            browser_requests_sent: 0,
            browser_requests_blocked: 0,
            browser_tabs_activated: 0,
            browser_get_forms_submitted: 0,
            browser_forms_attempted: 0,
            browser_coverage: BrowserCoverageGraph::default(),
            operation: QuickScanOperation::Crawl,
            selected_node_id: None,
            audit_items_total: 0,
            selected_records_without_status: 0,
            selected_records_without_response_bytes: 0,
            max_audit_items: 0,
            audit_items_done: 0,
            audit_items_skipped: 0,
            mode: req.mode,
            audit_level: req.audit_level,
            requests_per_second: req.requests_per_second,
            audit_requests_sent: 0,
            audit_checks_skipped: 0,
            audit_check_coverage: Vec::new(),
            audit_skip_reasons: Vec::new(),
            pages_crawled: 0,
            metadata_responses: Some(CrawlMetadataResponses::default()),
            security_metadata_samples: Some(Vec::new()),
            navigation_responses_missing: Some(0),
            metadata_responses_missing: Some(0),
            depth_reached: 0,
            pages_by_depth: Vec::new(),
            page_samples_by_depth: Vec::new(),
            indexed_pages_by_depth: Some(Vec::new()),
            http_status_counts_by_depth: Vec::new(),
            urls_discovered: 1,
            findings_count: 0,
            passive_responses_submitted: 0,
            passive_check_coverage: Vec::new(),
            current_url: target.url.display_url(),
            error_text: String::new(),
            actor_name: req.attribution.actor_name.clone(),
            actor_kind: req.attribution.actor_kind.clone(),
            task_id: req.attribution.task_id.clone(),
            created_at_ms: now_ms(),
            finished_at_ms: None,
        };

        self.register_job(&store, &initial)?;

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let ctrl = Arc::new(QuickScanControl {
            cancelled: AtomicBool::new(false),
            cancel_tx,
        });
        {
            let mut guard = self.controls.lock().unwrap();
            guard.insert(job_id.clone(), Arc::clone(&ctrl));
        }
        let _ = events.send(NodeEvent::QuickScanUpdated(initial.clone()));

        let runner = Arc::clone(self);
        let project_id = req.project_id.clone();
        let attribution = req.attribution.clone();
        let session_id = req.session_id.clone();
        let pool_id = req.pool_id.clone();
        let include_subdomains = req.include_subdomains;
        let branch_prefix = branch_path_prefix;
        let mode = req.mode;
        let engine = req.engine;
        let allow_state_changing = req.allow_state_changing;
        let audit_level = req.audit_level;
        let rate_gate = req
            .requests_per_second
            .map(|rate| Arc::new(RequestRateGate::new(rate)));
        let jid = job_id.clone();

        tokio::spawn(async move {
            if engine == CrawlEngine::Browser {
                runner.execute_browser_crawl(
                    store, events, jid, project_id, target, max_pages, max_depth,
                    include_subdomains, mode, audit_level, audit_request_limit, rate_gate, attribution,
                    session_id, pool_id, allow_state_changing, branch_prefix,
                    additional_seeds, ctrl, cancel_rx,
                ).await;
            } else {
                runner.execute_crawl(
                    store,
                    events,
                    jid,
                    project_id,
                    target,
                    max_pages,
                    max_depth,
                    include_subdomains,
                    mode,
                    audit_level,
                    audit_request_limit,
                    rate_gate,
                    concurrency,
                    delay_ms,
                    attribution,
                    session_id,
                    pool_id,
                    branch_prefix,
                    additional_seeds,
                    ctrl,
                    cancel_rx,
                )
                .await;
            }
        });

        Ok(initial)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_crawl(
        self: Arc<Self>,
        store: Arc<dyn ProjectStore>,
        events: broadcast::Sender<NodeEvent>,
        job_id: String,
        project_id: String,
        target: spidertron_core::crawl::QuickScanTarget,
        max_pages: u32,
        max_depth: u32,
        include_subdomains: bool,
        mode: QuickScanMode,
        audit_level: AuditLevel,
        audit_request_limit: usize,
        rate_gate: Option<Arc<RequestRateGate>>,
        concurrency: u32,
        delay_ms: u64,
        attribution: ActorAttribution,
        session_id: Option<String>,
        pool_id: Option<String>,
        branch_prefix: Option<String>,
        additional_seeds: Vec<CrawlUrl>,
        ctrl: Arc<QuickScanControl>,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
        // Keep the shallowest known depth so a sitemap can promote a URL that
        // was also found through a longer HTML path.
        let mut visited: HashMap<CrawlUrl, u32> = HashMap::new();
        let mut path_query_counts: HashMap<String, usize> = HashMap::new();
        let mut queue: VecDeque<(CrawlUrl, u32)> = VecDeque::new();
        let mut origin_rule_seen: HashSet<(String, String)> = HashSet::new();
        let mut audit_candidates: Vec<String> = Vec::new();
        // HTML documents already read in this job. A catch-all route serves the same
        // document at every unknown path; reading it again only resolves its relative
        // links against paths that do not exist.
        let mut seen_documents: HashSet<u64> = HashSet::new();

        let mut pages_crawled: u32 = 0;
        let mut depth_report = CrawlDepthReport::default();
        let mut findings_count: u32 = 0;
        let mut passive_responses_submitted = 0u32;
        let mut passive_check_coverage = Vec::new();
        let mut active_seed = target.url.clone();
        let mut pause_reason: Option<String>;

        // 1. Fetch the seed URL first so bare domains can cleanly fall back from HTTPS -> HTTP if needed.
        visited.insert(active_seed.clone(), 0);
        *path_query_counts.entry(active_seed.path_key()).or_insert(0) += 1;

        let seed_res = tokio::select! {
            _ = cancel_rx.changed() => None,
            res = fetch_crawl_url_pooled(
                Arc::clone(&store),
                events.clone(),
                &project_id,
                &active_seed,
                &attribution,
                session_id.clone(),
                pool_id.clone(),
                rate_gate.as_deref(),
            ) => Some(res),
        };

        let mut first_outcome = match seed_res {
            None => {
                self.finish_job(
                    store.as_ref(),
                    &events,
                    &job_id,
                    pages_crawled,
                    visited.len() as u32,
                    findings_count,
                    "cancelled",
                    String::new(),
                    Some(now_ms()),
                );
                return;
            }
            Some(CrawlFetchOutcome::Blocked(reason)) => {
                self.finish_job(
                    store.as_ref(),
                    &events,
                    &job_id,
                    pages_crawled,
                    visited.len() as u32,
                    findings_count,
                    "paused",
                    reason.to_string(),
                    None,
                );
                return;
            }
            Some(CrawlFetchOutcome::Fetched {
                outcome,
                pause_reason: pr,
            }) => {
                pause_reason = pr;
                outcome
            }
        };
        pages_crawled += 1;

        if pause_reason.is_none()
            && first_outcome.raw_response.is_empty()
            && !first_outcome.error_text.is_empty()
            && !target.explicit_scheme
            && !target.explicit_port
            && active_seed.scheme == "https"
            && pages_crawled < max_pages
            && !ctrl.cancelled.load(Ordering::SeqCst)
        {
            let http_fallback = CrawlUrl {
                scheme: "http".into(),
                host: active_seed.host.clone(),
                port: 80,
                path: active_seed.path.clone(),
                query: active_seed.query.clone(),
            };
            let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
            if is_in_scope(
                &live_rules,
                &http_fallback.scheme,
                &http_fallback.host,
                http_fallback.port,
                &http_fallback.path,
                false,
            ) {
                active_seed = http_fallback;
                visited.insert(active_seed.clone(), 0);
                *path_query_counts.entry(active_seed.path_key()).or_insert(0) += 1;
                self.update_job(store.as_ref(), &events, &job_id, |j| {
                    j.seed_url = active_seed.display_url();
                    j.current_url = active_seed.display_url();
                });
                let fb_res = tokio::select! {
                    _ = cancel_rx.changed() => None,
                    res = fetch_crawl_url_pooled(
                        Arc::clone(&store),
                        events.clone(),
                        &project_id,
                        &active_seed,
                        &attribution,
                        session_id.clone(),
                        pool_id.clone(),
                        rate_gate.as_deref(),
                    ) => Some(res),
                };
                match fb_res {
                    None => {
                        self.finish_job(
                            store.as_ref(),
                            &events,
                            &job_id,
                            pages_crawled,
                            visited.len() as u32,
                            findings_count,
                            "cancelled",
                            String::new(),
                            Some(now_ms()),
                        );
                        return;
                    }
                    Some(CrawlFetchOutcome::Blocked(reason)) => {
                        self.finish_job(
                            store.as_ref(),
                            &events,
                            &job_id,
                            pages_crawled,
                            visited.len() as u32,
                            findings_count,
                            "paused",
                            reason.to_string(),
                            None,
                        );
                        return;
                    }
                    Some(CrawlFetchOutcome::Fetched {
                        outcome,
                        pause_reason: pr,
                    }) => {
                        pause_reason = pr;
                        first_outcome = outcome;
                        pages_crawled += 1;
                    }
                }
            }
        }

        // Report the selected seed after automatic scheme fallback has settled.
        if first_outcome.raw_response.is_empty() {
            depth_report.record_missing(&active_seed);
            self.update_job(store.as_ref(), &events, &job_id, |job| depth_report.write_to(job));
        }
        // Analyze seed response + enqueue discovered links and well-known discovery endpoints
        if !first_outcome.raw_response.is_empty() {
            depth_report.record(store.as_ref(), &job_id, &active_seed, 0, &first_outcome.exchange);
            if mode == QuickScanMode::CrawlAndAudit {
                let found = run_passive_checks_with_dedup(
                    Arc::clone(&store),
                    events.clone(),
                    &project_id,
                    &first_outcome.exchange.id,
                    attribution.task_id.clone(),
                    Some(&mut origin_rule_seen),
                    Some(&mut passive_check_coverage),
                );
                passive_responses_submitted += 1;
                findings_count += found.len() as u32;
                if audit_level.includes_active()
                    && is_active_audit_candidate(store.as_ref(), &first_outcome.exchange, audit_level, false)
                {
                    audit_candidates.push(first_outcome.exchange.id.clone());
                }
            }

            let live_rules = store.list_scope_rules(&project_id).unwrap_or_default();
            if let Some(key) = html_document_key(&first_outcome.raw_response) { seen_documents.insert(key); }
            let discovered = restrict_branch_candidates(
                extract_links_from_outcome(&active_seed, &first_outcome, true),
                branch_prefix.as_deref(), &target.url,
            );
            enqueue_candidates(
                discovered,
                if is_crawl_metadata(&active_seed) { 0 } else { 1 },
                max_depth,
                &target.url.host,
                active_seed.port,
                include_subdomains,
                &live_rules,
                &mut visited,
                &mut path_query_counts,
                &mut queue,
            );

            enqueue_candidates(
                restrict_branch_candidates(additional_seeds, branch_prefix.as_deref(), &target.url),
                0, max_depth, &target.url.host, active_seed.port, include_subdomains,
                &live_rules, &mut visited, &mut path_query_counts, &mut queue,
            );

            // Seed standard discovery endpoints on the working origin if max_depth >= 1.
            if max_depth >= 1 && branch_prefix.as_deref().is_none_or(|prefix| prefix == "/") {
                enqueue_candidates(
                    initial_metadata_urls(&active_seed, mode),
                    0,
                    max_depth,
                    &target.url.host,
                    active_seed.port,
                    include_subdomains,
                    &live_rules,
                    &mut visited,
                    &mut path_query_counts,
                    &mut queue,
                );
            }
        } else if !first_outcome.error_text.is_empty() && pause_reason.is_none() {
            self.finish_job(
                store.as_ref(),
                &events,
                &job_id,
                pages_crawled,
                visited.len() as u32,
                findings_count,
                "failed",
                first_outcome.error_text.clone(),
                Some(now_ms()),
            );
            return;
        }

        self.update_job(store.as_ref(), &events, &job_id, |j| {
            j.pages_crawled = pages_crawled;
            depth_report.write_to(j);
            j.urls_discovered = visited.len() as u32;
            j.findings_count = findings_count;
            j.passive_responses_submitted = passive_responses_submitted;
            j.passive_check_coverage = passive_check_coverage.clone();
        });

        if let Some(reason) = pause_reason {
            self.finish_job(
                store.as_ref(),
                &events,
                &job_id,
                pages_crawled,
                visited.len() as u32,
                findings_count,
                "paused",
                reason,
                None,
            );
            return;
        }

        // 2. Bounded concurrent BFS crawl loop with live scope re-check & shared pool leases
        while !queue.is_empty()
            && pages_crawled < max_pages
            && !ctrl.cancelled.load(Ordering::SeqCst)
            && pause_reason.is_none()
        {
            let remaining = (max_pages - pages_crawled) as usize;
            let batch_size = (concurrency as usize).min(remaining).min(queue.len());
            let metadata_batch = queue.front().is_some_and(|(url, _)| is_crawl_metadata(url));
            let mut batch = Vec::with_capacity(batch_size);
            while batch.len() < batch_size {
                if metadata_batch && queue.front().is_some_and(|(url, _)| !is_crawl_metadata(url)) {
                    break;
                }
                let Some(item) = queue.pop_front() else { break; };
                if visited.get(&item.0) == Some(&item.1) {
                    batch.push(item);
                }
            }
            if batch.is_empty() {
                continue;
            }

            if let Some((first_url, _)) = batch.first() {
                let cur = first_url.display_url();
                self.update_job(store.as_ref(), &events, &job_id, |j| {
                    j.current_url = cur;
                });
            }

            let mut set = JoinSet::new();
            for (url, depth) in batch {
                let store_c = Arc::clone(&store);
                let events_c = events.clone();
                let pid_c = project_id.clone();
                let attr_c = attribution.clone();
                let sess_c = session_id.clone();
                let pool_c = pool_id.clone();
                let rate_gate_c = rate_gate.clone();
                let ctrl_c = Arc::clone(&ctrl);
                set.spawn(async move {
                    if ctrl_c.cancelled.load(Ordering::SeqCst) {
                        return None;
                    }
                    if delay_ms > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                    }
                    if ctrl_c.cancelled.load(Ordering::SeqCst) {
                        return None;
                    }
                    let res = fetch_crawl_url_pooled(
                        store_c, events_c, &pid_c, &url, &attr_c, sess_c, pool_c,
                        rate_gate_c.as_deref(),
                    )
                    .await;
                    Some((url, depth, res))
                });
            }

            loop {
                let joined = tokio::select! {
                    _ = cancel_rx.changed() => {
                        if ctrl.cancelled.load(Ordering::SeqCst) {
                            set.abort_all();
                            break;
                        }
                        continue;
                    }
                    res = set.join_next() => match res {
                        Some(r) => r,
                        None => break,
                    }
                };
                let Ok(Some((url, depth, fetch_res))) = joined else {
                    continue;
                };
                match fetch_res {
                    CrawlFetchOutcome::Blocked(reason) => {
                        pause_reason = Some(reason.to_string());
                        set.abort_all();
                        break;
                    }
                    CrawlFetchOutcome::Fetched {
                        outcome,
                        pause_reason: pr,
                    } => {
                        pages_crawled += 1;
                        if let Some(reason) = pr {
                            pause_reason = Some(reason);
                            set.abort_all();
                        }

                        if outcome.raw_response.is_empty() {
                            depth_report.record_missing(&url);
                        } else {
                            depth_report.record(store.as_ref(), &job_id, &url, depth, &outcome.exchange);
                            if mode == QuickScanMode::CrawlAndAudit {
                                let found = run_passive_checks_with_dedup(
                                    Arc::clone(&store),
                                    events.clone(),
                                    &project_id,
                                    &outcome.exchange.id,
                                    attribution.task_id.clone(),
                                    Some(&mut origin_rule_seen),
                                    Some(&mut passive_check_coverage),
                                );
                                passive_responses_submitted += 1;
                                findings_count += found.len() as u32;
                                if audit_level.includes_active()
                                    && is_active_audit_candidate(store.as_ref(), &outcome.exchange, audit_level, false)
                                {
                                    audit_candidates.push(outcome.exchange.id.clone());
                                }
                            }

                            if (is_crawl_metadata(&url) || depth < max_depth)
                                && pause_reason.is_none()
                            {
                                // Re-read LIVE project scope before enqueueing any newly discovered URLs!
                                let live_rules =
                                    store.list_scope_rules(&project_id).unwrap_or_default();
                                let repeated_document = html_document_key(&outcome.raw_response)
                                    .is_some_and(|key| !seen_documents.insert(key));
                                let discovered = if repeated_document { Vec::new() } else { restrict_branch_candidates(
                                    extract_links_from_outcome(&url, &outcome, true),
                                    branch_prefix.as_deref(), &target.url,
                                ) };
                                enqueue_candidates(
                                    discovered,
                                    if is_crawl_metadata(&url) { depth } else { depth + 1 },
                                    max_depth,
                                    &target.url.host,
                                    active_seed.port,
                                    include_subdomains,
                                    &live_rules,
                                    &mut visited,
                                    &mut path_query_counts,
                                    &mut queue,
                                );
                            }
                        }
                    }
                }
            }

            self.update_job(store.as_ref(), &events, &job_id, |j| {
                j.pages_crawled = pages_crawled;
                depth_report.write_to(j);
                j.urls_discovered = visited.len() as u32;
                j.findings_count = findings_count;
                j.passive_responses_submitted = passive_responses_submitted;
                j.passive_check_coverage = passive_check_coverage.clone();
            });
        }

        let crawl_limit_reason = if pages_crawled >= max_pages {
            queued_page_limit_reason("crawl", max_pages, queue.iter(), &visited)
        } else {
            None
        };
        let mut audit_limit_reached = false;
        if mode == QuickScanMode::CrawlAndAudit
            && audit_level.includes_active()
            && !ctrl.cancelled.load(Ordering::SeqCst)
            && pause_reason.is_none()
        {
            self.update_job(store.as_ref(), &events, &job_id, |job| {
                job.phase = "auditing".into();
            });
            let mut audit_requests_sent = 0usize;
            let candidate_count = audit_candidates.len();
            let mut audited_candidates = 0usize;
            for exchange_id in audit_candidates {
                if ctrl.cancelled.load(Ordering::SeqCst)
                    || audit_requests_sent >= audit_request_limit
                {
                    break;
                }
                let result = run_audit_candidate(
                    Arc::clone(&store),
                    events.clone(),
                    ActiveScanRequest {
                        project_id: project_id.clone(),
                        exchange_id,
                        attribution: attribution.clone(),
                        allow_state_changing: false,
                    },
                    audit_level,
                    (audit_request_limit - audit_requests_sent).min(audit_level.per_item_budget()),
                    rate_gate.as_deref(),
                    Some(&ctrl.cancelled),
                    Some(self.oast.as_ref()),
                )
                .await;
                match result {
                    Ok(summary) if summary.probes_sent > 0 => {
                        self.record_audit_coverage(store.as_ref(), &events, &job_id, &summary.check_coverage);
                        audit_requests_sent += summary.probes_sent;
                        audited_candidates += 1;
                        findings_count += summary.findings.len() as u32;
                        self.record_audit_skips(store.as_ref(), &events, &job_id,
                            &summary.check_coverage, &summary.skipped_checks);
                        audit_limit_reached |= summary.incomplete;
                        self.update_job(store.as_ref(), &events, &job_id, |job| {
                            job.audit_requests_sent = audit_requests_sent as u32;
                            job.findings_count = findings_count;
                            job.passive_responses_submitted = passive_responses_submitted;
                            job.passive_check_coverage = passive_check_coverage.clone();
                        });
                    }
                    Ok(summary) => {
                        self.record_audit_coverage(store.as_ref(), &events, &job_id, &summary.check_coverage);
                        self.record_audit_skips(store.as_ref(), &events, &job_id,
                            &summary.check_coverage, &summary.skipped_checks);
                        pause_reason = Some("audit stopped by live scope or resource budget".into());
                        break;
                    }
                    Err(error) => {
                        pause_reason = Some(error);
                        break;
                    }
                }
            }
            audit_limit_reached |= audit_requests_sent >= audit_request_limit
                && audited_candidates < candidate_count;
        }

        if ctrl.cancelled.load(Ordering::SeqCst) {
            self.finish_job(
                store.as_ref(),
                &events,
                &job_id,
                pages_crawled,
                visited.len() as u32,
                findings_count,
                "cancelled",
                String::new(),
                Some(now_ms()),
            );
        } else if let Some(reason) = pause_reason {
            self.finish_job(
                store.as_ref(),
                &events,
                &job_id,
                pages_crawled,
                visited.len() as u32,
                findings_count,
                "paused",
                reason,
                None,
            );
        } else if audit_limit_reached || crawl_limit_reason.is_some() || depth_report.navigation_responses_missing > 0
            || depth_report.metadata_responses_missing > 0 {
            let mut reasons: Vec<_> = crawl_limit_reason.into_iter().collect();
            if depth_report.navigation_responses_missing > 0 {
                reasons.push(format!("Navigation attempts without a captured response: {}", depth_report.navigation_responses_missing));
            }
            if depth_report.metadata_responses_missing > 0 {
                reasons.push(format!("Metadata attempts without a captured response: {}", depth_report.metadata_responses_missing));
            }
            if audit_limit_reached {
                if self.get_job(&project_id, &job_id)
                    .is_some_and(|job| job.audit_requests_sent < audit_request_limit as u32) {
                    reasons.push("one or more active checks were incomplete".into());
                } else {
                    reasons.push(format!("audit request limit of {audit_request_limit} reached"));
                }
            }
            self.finish_job(
                store.as_ref(),
                &events,
                &job_id,
                pages_crawled,
                visited.len() as u32,
                findings_count,
                "incomplete",
                reasons.join("; "),
                Some(now_ms()),
            );
        } else {
            self.finish_job(
                store.as_ref(),
                &events,
                &job_id,
                pages_crawled,
                visited.len() as u32,
                findings_count,
                "completed",
                String::new(),
                Some(now_ms()),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_job(
        &self,
        store: &dyn ProjectStore,
        events: &broadcast::Sender<NodeEvent>,
        job_id: &str,
        pages_crawled: u32,
        urls_discovered: u32,
        findings_count: u32,
        status: &str,
        error_text: String,
        finished_at_ms: Option<i64>,
    ) {
        self.update_job(store, events, job_id, |j| {
            j.pages_crawled = pages_crawled;
            j.urls_discovered = urls_discovered;
            j.findings_count = findings_count;
            let errors: u64 = j.passive_check_coverage.iter()
                .filter_map(|check| check.storage_errors).map(u64::from).sum();
            // Built-in passive families share one decoded view per exchange.
            let incomplete_bodies = j.passive_check_coverage.iter()
                .filter_map(|check| check.bodies_incomplete).max().unwrap_or(0);
            let (status, error_text) = if errors > 0 && status == "completed" {
                ("incomplete", format!("Passive finding storage errors: {errors}"))
            } else if incomplete_bodies > 0 && status == "completed" {
                ("incomplete", format!("Passive body inspection incomplete for {incomplete_bodies} response(s)"))
            } else {
                (status, error_text)
            };
            j.status = status.into();
            j.phase = status.into();
            if !error_text.is_empty() {
                j.error_text = error_text;
            }
            j.finished_at_ms = finished_at_ms;
        });
        if let Ok(mut guard) = self.controls.lock() {
            guard.remove(job_id);
        }
    }
}

impl Default for QuickScanRunner {
    fn default() -> Self {
        Self::new()
    }
}

async fn fetch_crawl_url_pooled(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    project_id: &str,
    url: &CrawlUrl,
    attribution: &ActorAttribution,
    session_id: Option<String>,
    pool_id: Option<String>,
    rate_gate: Option<&RequestRateGate>,
) -> CrawlFetchOutcome {
    // Re-check LIVE project scope & acquire shared pool lease before every crawl fetch!
    let lease = match global_pool_manager()
        .acquire_lease(
            store.as_ref(),
            project_id,
            pool_id.as_deref(),
            &url.scheme,
            &url.host,
            url.port,
            &url.path,
            true,
        )
        .await
    {
        Ok(l) => l,
        Err(reason) => return CrawlFetchOutcome::Blocked(reason),
    };
    if let Some(gate) = rate_gate {
        gate.wait().await;
    }
    // A scope rule may change while the pool or per-job rate gate is waiting.
    let live_rules = store.list_scope_rules(project_id).unwrap_or_default();
    if !is_in_scope(&live_rules, &url.scheme, &url.host, url.port, &url.path, false) {
        return CrawlFetchOutcome::Blocked(PoolBlockReason::ScopeRevoked(url.display_url()));
    }

    let raw_request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Spidertron-QuickScan/{}\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        url.request_target(),
        url.host_header(),
        VERSION,
    )
    .into_bytes();

    let outcome = send_raw_request(
        Arc::clone(&store),
        events,
        ReplayRequestParams {
            project_id: project_id.to_string(),
            target_host: url.host.clone(),
            target_port: url.port,
            use_tls: url.use_tls(),
            raw_request,
            auto_content_length: false,
            source: TrafficSource::Crawler,
            attribution: attribution.clone(),
            parent_exchange_id: None,
            run_passive: false, // QuickScan runs deduped passive checks synchronously for accurate counts
            connect_ip: None,
            sni_override: None,
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id,
            protected_fields: Vec::new(),
        },
    )
    .await;

    let mut pause_reason = None;
    if let Some(ref l) = lease {
        let timed_out = outcome.exchange.failure_stage.contains("timeout")
            || outcome.error_text.to_ascii_lowercase().contains("timeout");
        if let PoolOutcomeAction::PauseJob(msg) = global_pool_manager().record_outcome(
            store.as_ref(),
            project_id,
            &l.pool_id,
            outcome.exchange.status_code,
            timed_out,
        ) {
            pause_reason = Some(msg);
        }
    }

    CrawlFetchOutcome::Fetched {
        outcome,
        pause_reason,
    }
}

/// A key for a successful HTML document's body, used to recognise the same document
/// served again at another path.
fn html_document_key(raw_response: &[u8]) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    let parsed = parse_raw_response(raw_response).ok()?;
    if parsed.status_code != 200 || !header_value(&parsed.headers, "content-type")?.to_ascii_lowercase().contains("html") {
        return None;
    }
    let (_, offset, _) = find_header_end(raw_response)?;
    let body = raw_response.get(offset..)?;
    if body.len() < 64 { return None; } // too small to tell documents apart
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    body.hash(&mut hasher);
    Some(hasher.finish())
}

fn extract_links_from_outcome(
    url: &CrawlUrl,
    outcome: &crate::replay::ReplaySendOutcome,
    include_inline_scripts: bool,
) -> Vec<CrawlUrl> {
    // A configured-file probe is a terminal discovery request, even when an
    // application serves its HTML fallback or login redirect at this path.
    if matches!(url.path.as_str(), "/.git/config" | "/.git/HEAD" | "/.git/index" | "/.env" | "/.htpasswd" | "/web.config" | "/appsettings.json" | "/actuator/env" | "/phpinfo.php" | "/metrics")
        || (url.path == "/server-status" && url.query == "auto") {
        return Vec::new();
    }
    let Ok(parsed) = parse_raw_response(&outcome.raw_response) else {
        return Vec::new();
    };
    let openapi_document = is_openapi_json_path(&url.path);
    if openapi_document && parsed.status_code != 200 {
        return Vec::new();
    }
    let mut out = Vec::new();

    if (300..400).contains(&parsed.status_code) {
        if let Some(loc) = header_value(&parsed.headers, "location") {
            if let Some(target) = resolve_url(url, loc) {
                if is_crawlable_asset(&target.path) {
                    out.push(target);
                }
            }
        }
    }
    if (200..300).contains(&parsed.status_code) {
        let mut link_candidates_remaining = 32;
        for header in parsed.headers.iter()
            .filter(|header| header.name.eq_ignore_ascii_case("link"))
            .take(8)
        {
            let mut links = extract_next_link_header_urls(url, &header.value);
            links.extend(extract_service_desc_link_header_urls(url, &header.value));
            links.extend(extract_sitemap_link_header_urls(url, &header.value));
            links.truncate(link_candidates_remaining);
            link_candidates_remaining -= links.len();
            out.extend(links);
            if link_candidates_remaining == 0 { break; }
        }
        let refresh_headers: Vec<_> = parsed.headers.iter()
            .filter(|header| header.name.eq_ignore_ascii_case("refresh"))
            .collect();
        if refresh_headers.len() == 1 {
            if let Some(target) = extract_refresh_header_url(url, &refresh_headers[0].value) {
                out.push(target);
            }
        }
    }

    let body_offset = find_header_end(&outcome.raw_response)
        .map(|(_, off, _)| off)
        .unwrap_or(outcome.raw_response.len());
    // Keep both HTTP content decoding and sitemap file decompression bounded.
    const MAX_DISCOVERY_BODY: usize = 512 * 1024;
    // Application bundles are routinely larger than other discovery documents, and their
    // endpoint strings sit anywhere in the file.
    const MAX_SCRIPT_DISCOVERY_BODY: usize = 4 * 1024 * 1024;
    const MAX_SCRIPT_PATHS: usize = 200;
    let ct = header_value(&parsed.headers, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let path_lower = url.path.to_ascii_lowercase();
    let is_script = ct.contains("javascript") || path_lower.ends_with(".js") || path_lower.ends_with(".mjs");
    let decoded = decoded_body_view_bounded(
        &outcome.raw_response,
        &parsed.headers,
        body_offset,
        if is_script { MAX_SCRIPT_DISCOVERY_BODY } else { MAX_DISCOVERY_BODY },
    );
    let discovery_truncated = decoded.truncated;
    let is_gzip_sitemap = path_lower.ends_with(".xml.gz");
    let is_text_sitemap = is_text_sitemap_path(&path_lower);
    if decoded.truncated && (is_gzip_sitemap || is_text_sitemap) {
        return out;
    }
    let body = if is_gzip_sitemap && decoded.bytes.starts_with(&[0x1f, 0x8b]) {
        let mut inflater = GzDecoder::new(decoded.bytes.as_slice()).take((MAX_DISCOVERY_BODY + 1) as u64);
        let mut inflated = Vec::new();
        if inflater.read_to_end(&mut inflated).is_err() || inflated.len() > MAX_DISCOVERY_BODY {
            return out;
        }
        inflated
    } else {
        decoded.bytes
    };
    let body_text = String::from_utf8_lossy(&body);
    if path_lower.ends_with(".map") {
        return if !discovery_truncated && (200..300).contains(&parsed.status_code) && ct.contains("json") {
            extract_source_map_js_paths(url, &body)
        } else { Vec::new() };
    }
    if openapi_document {
        return if !discovery_truncated && ct.contains("json") {
            extract_openapi_get_urls(url, &body)
        } else { Vec::new() };
    }

    if path_lower == "/robots.txt" && (200..300).contains(&parsed.status_code) {
        out.extend(extract_robots_urls(url, &body_text));
    } else if (path_lower.ends_with(".xml") || is_gzip_sitemap || ct.contains("xml"))
        && (200..300).contains(&parsed.status_code)
    {
        out.extend(extract_sitemap_xml_urls(url, &body_text));
    } else if is_text_sitemap && (200..300).contains(&parsed.status_code) {
        out.extend(extract_text_sitemap_urls(&body_text));
    } else if ct.contains("json") && !discovery_truncated && (200..300).contains(&parsed.status_code) {
        out.extend(extract_openapi_get_urls(url, &body));
        out.extend(extract_json_next_urls(url, &body));
        if matches!(path_lower.rsplit('/').next().unwrap_or(""), "manifest.json")
            || path_lower.ends_with(".webmanifest")
            || ct.contains("manifest+json")
        {
            if let Some(start) = extract_manifest_start_url(url, &body) {
                out.push(start);
            }
            out.extend(extract_manifest_shortcut_urls(url, &body));
        }
    } else if !is_script
        && (ct.contains("text/html") || body_text.contains("<a ") || body_text.contains("<form "))
    {
        // A script is never read as HTML: bundles carry markup templates, and reading those
        // as a page both invents links from code fragments and skips endpoint extraction.
        out.extend(if include_inline_scripts {
            extract_html_links_with_inline_scripts(url, &body_text)
        } else {
            extract_html_links(url, &body_text)
        });
    } else if is_script {
        out.extend(extract_js_paths_limited(url, &body_text, MAX_SCRIPT_PATHS));
        let map_headers: Vec<_> = parsed.headers.iter()
            .filter(|header| header.name.eq_ignore_ascii_case("sourcemap")).collect();
        let map_reference = if map_headers.is_empty() {
            (!discovery_truncated).then(|| extract_js_source_map_reference(&body_text)).flatten()
        } else if map_headers.len() == 1 {
            Some(map_headers[0].value.as_str())
        } else { None };
        if let Some(reference) = map_reference {
            if reference.starts_with("data:") {
                if !discovery_truncated {
                    out.extend(extract_inline_source_map_js_paths(url, reference));
                }
            } else if reference.len() <= 2_048 {
                if let Some(map_url) = resolve_url(url, reference)
                    .filter(|candidate| candidate.path.to_ascii_lowercase().ends_with(".map")) {
                    out.push(map_url);
                }
            }
        }
    }

    out
}

fn is_active_audit_candidate(
    store: &dyn ProjectStore, exchange: &ExchangeSummary, level: AuditLevel,
    allow_state_changing: bool,
) -> bool {
    if exchange.method.eq_ignore_ascii_case("POST") {
        return allow_state_changing
            && exchange.status_code.is_some_and(|code| (200..300).contains(&code))
            && store.get_exchange(&exchange.project_id, &exchange.id).ok().flatten()
                .is_some_and(|detail|
                    crate::scanner::form_parameter_names(&detail.req_raw).is_some()
                        || crate::scanner_json::json_string_fields(&detail.req_raw).is_some()
                        || matches!(level, AuditLevel::ExtendedActive | AuditLevel::IntrusiveActive)
                            && crate::scanner_json::json_number_fields(&detail.req_raw).is_some());
    }
    if !exchange.method.eq_ignore_ascii_case("GET") { return false; }
    if crate::scanner_extension_filter::is_candidate(exchange) { return true; }
    if exchange.status_code.is_some_and(|code| (200..300).contains(&code)) {
        return level == AuditLevel::IntrusiveActive
            || exchange.content_type.to_ascii_lowercase().contains("text/html")
            || !exchange.query.is_empty();
    }
    matches!(level, AuditLevel::ExtendedActive | AuditLevel::IntrusiveActive)
        && exchange.status_code.is_some_and(crate::scanner_redirect::is_redirect_status)
        && crate::scanner_redirect::has_destination_parameter(&exchange.query)
}

fn matches_selected_audit_target(exchange: &ExchangeSummary, target: &SelectedAuditTarget) -> bool {
    exchange.scheme.eq_ignore_ascii_case(&target.scheme)
        && exchange.host.eq_ignore_ascii_case(&target.host)
        && exchange.port == target.port
        && match target.kind {
            SiteMapNodeKind::Endpoint => exchange.path == target.path,
            SiteMapNodeKind::Host | SiteMapNodeKind::Directory => {
                path_matches_prefix(&exchange.path, &target.path)
            }
        }
}

fn exchange_url(exchange: &ExchangeSummary) -> String {
    let query = if exchange.query.is_empty() {
        String::new()
    } else {
        format!("?{}", exchange.query)
    };
    format!(
        "{}://{}:{}{}{}",
        exchange.scheme, exchange.host, exchange.port, exchange.path, query
    )
}

fn is_text_sitemap_path(path: &str) -> bool {
    let filename = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    filename.starts_with("sitemap") && filename.ends_with(".txt")
}

fn is_openapi_json_path(path: &str) -> bool {
    matches!(path.rsplit('/').next().unwrap_or("").to_ascii_lowercase().as_str(),
        "openapi.json" | "swagger.json")
}

fn is_crawl_metadata(url: &CrawlUrl) -> bool {
    let path = url.path.to_ascii_lowercase();
    path == "/robots.txt"
        || path == "/.well-known/security.txt"
        || path == "/.git/config"
        || path == "/.git/head"
        || path == "/.git/index"
        || path == "/.env"
        || path == "/.htpasswd"
        || path == "/web.config"
        || path == "/appsettings.json"
        || path == "/actuator/env"
        || path == "/phpinfo.php"
        || path == "/metrics"
        || (path == "/server-status" && url.query == "auto")
        || is_openapi_json_path(&path)
        || path.ends_with(".xml")
        || path.ends_with(".xml.gz")
        || is_text_sitemap_path(&path)
        || path.ends_with(".map")
}

fn initial_metadata_urls(seed: &CrawlUrl, mode: QuickScanMode) -> Vec<CrawlUrl> {
    let mut urls = vec![
        seed.with_path("/robots.txt"),
        seed.with_path("/sitemap.xml"),
        seed.with_path("/sitemap_index.xml"),
        seed.with_path("/sitemap.xml.gz"),
    ];
    if mode == QuickScanMode::CrawlAndAudit {
        urls.extend([
            seed.with_path("/.well-known/security.txt"),
            seed.with_path("/.git/config"),
            seed.with_path("/.git/HEAD"),
            seed.with_path("/.git/index"),
            seed.with_path("/.env"),
            seed.with_path("/.htpasswd"),
            seed.with_path("/web.config"),
            seed.with_path("/appsettings.json"),
            seed.with_path("/actuator/env"),
            seed.with_path("/phpinfo.php"),
            CrawlUrl { query: "auto".into(), ..seed.with_path("/server-status") },
            seed.with_path("/metrics"),
        ]);
    }
    urls.extend([seed.with_path("/openapi.json"), seed.with_path("/swagger.json")]);
    urls
}

fn is_crawl_discovery_metadata(url: &CrawlUrl) -> bool {
    let path = url.path.to_ascii_lowercase();
    path == "/robots.txt"
        || is_openapi_json_path(&path)
        || path.ends_with(".xml")
        || path.ends_with(".xml.gz")
        || is_text_sitemap_path(&path)
        || path.ends_with(".map")
}

fn queued_page_limit_reason<'a>(
    engine: &str,
    max_pages: u32,
    remaining: impl Iterator<Item = &'a (CrawlUrl, u32)>,
    visited: &HashMap<CrawlUrl, u32>,
) -> Option<String> {
    let mut navigation = 0;
    let mut metadata = 0;
    let mut shallowest: Option<u32> = None;
    for (url, depth) in remaining {
        if visited.get(url) != Some(depth) { continue; }
        if is_crawl_metadata(url) {
            metadata += 1;
        } else {
            navigation += 1;
            shallowest = Some(shallowest.unwrap_or(*depth).min(*depth));
        }
    }
    if navigation + metadata == 0 {
        return None;
    }
    let depth_note = shallowest.map(|depth| format!(", shallowest queued navigation depth {depth}"))
        .unwrap_or_default();
    Some(format!("{engine} page limit of {max_pages} reached (queued navigation URLs {navigation}, metadata URLs {metadata}{depth_note})"))
}

/// Task ID for one part of a job: `kind` is `crawl` or `audit`.
pub fn job_task_id(job_id: &str, kind: &str) -> String {
    format!("scan-{job_id}-{kind}")
}

fn job_task_status(job_status: &str) -> &str {
    if job_status == "completed" { "done" } else { job_status }
}

/// The tasks that represent a job in the project's task list, with their current status
/// and a one-line progress description.
fn job_tasks(job: &QuickScanJobRecord) -> Vec<TaskRecord> {
    let running = job.status == "running";
    let has_crawl = job.operation == QuickScanOperation::Crawl;
    let has_audit = job.operation == QuickScanOperation::SelectedAudit || job.mode == QuickScanMode::CrawlAndAudit;
    let auditing = !has_crawl || job.phase == "auditing";
    let level = match job.audit_level {
        AuditLevel::Passive => "passive",
        AuditLevel::BasicActive => "basic active",
        AuditLevel::ExtendedActive => "extended active",
        AuditLevel::IntrusiveActive => "intrusive active",
    };
    let outcome = if running || job.error_text.is_empty() { String::new() } else { format!(" {}", job.error_text) };
    let task = |kind: &str, title: String, status: &str, description: String| TaskRecord {
        id: job_task_id(&job.id, kind),
        project_id: job.project_id.clone(),
        title,
        description,
        status: status.to_string(),
        assignee: "spidertron".into(),
        external_ref: format!("scan:{}", job.id),
        created_by: job.actor_name.clone(),
        created_at_ms: job.created_at_ms,
        updated_at_ms: job.finished_at_ms.unwrap_or(job.created_at_ms),
    };
    let mut tasks = Vec::new();
    if has_crawl {
        let status = if !running { job_task_status(&job.status) } else if auditing { "done" } else { "in_progress" };
        let limit = if job.max_pages == 0 { String::new() } else { format!(" of {}", job.max_pages) };
        let current = if status == "in_progress" && !job.current_url.is_empty() { format!(" Now: {}", job.current_url) } else { String::new() };
        tasks.push(task("crawl", format!("Crawl {}", job.seed_url), status, format!(
            "{} pages{limit}, {} URLs found, depth {} of {}.{current}{}",
            job.pages_crawled, job.urls_discovered, job.depth_reached, job.max_depth,
            if has_audit { "" } else { outcome.as_str() })));
    }
    if has_audit {
        let status = if !running { job_task_status(&job.status) } else if auditing { "in_progress" } else { "open" };
        let items = if job.audit_items_total > 0 { format!("{} of {} items, ", job.audit_items_done, job.audit_items_total) } else { String::new() };
        let current = if status == "in_progress" && !job.current_url.is_empty() { format!(" Now: {}", job.current_url) } else { String::new() };
        tasks.push(task("audit", format!("Audit {} ({level})", job.seed_url), status, format!(
            "{items}{} responses inspected, {} active requests, {} findings.{current}{outcome}",
            job.passive_responses_submitted, job.audit_requests_sent, job.findings_count)));
    }
    tasks
}

fn assign_browser_queue_origins(
    queue: &VecDeque<(CrawlUrl, u32)>,
    origins: &mut HashMap<CrawlUrl, String>,
    state_id: &str,
    limit: usize,
) {
    for (url, _) in queue.iter().take(limit) {
        origins.entry(url.clone()).or_insert_with(|| state_id.to_string());
    }
}

fn prioritize_browser_application_urls(queue: &mut VecDeque<(CrawlUrl, u32)>) {
    let mut application = VecDeque::new();
    let mut metadata = VecDeque::new();
    while let Some(item) = queue.pop_front() {
        if is_crawl_metadata(&item.0) { metadata.push_back(item); }
        else { application.push_back(item); }
    }
    queue.extend(application);
    queue.extend(metadata);
}

fn restrict_branch_candidates(candidates: Vec<CrawlUrl>, prefix: Option<&str>, origin: &CrawlUrl) -> Vec<CrawlUrl> {
    match prefix {
        Some(prefix) => candidates.into_iter()
            .filter(|url| path_matches_prefix(&url.path, prefix) && url.origin_key() == origin.origin_key()).collect(),
        None => candidates,
    }
}

fn enqueue_candidates(
    candidates: Vec<CrawlUrl>,
    depth: u32,
    max_depth: u32,
    target_host: &str,
    target_port: u16,
    include_subdomains: bool,
    scope_rules: &[ScopeRule],
    visited: &mut HashMap<CrawlUrl, u32>,
    path_query_counts: &mut HashMap<String, usize>,
    queue: &mut VecDeque<(CrawlUrl, u32)>,
) {
    enqueue_candidates_with_variant_limit(candidates, depth, max_depth, target_host,
        target_port, include_subdomains, scope_rules, visited, path_query_counts, queue, 3);
}

fn enqueue_browser_form_candidates(
    candidates: Vec<CrawlUrl>,
    depth: u32,
    max_depth: u32,
    target_host: &str,
    target_port: u16,
    include_subdomains: bool,
    scope_rules: &[ScopeRule],
    visited: &mut HashMap<CrawlUrl, u32>,
    path_query_counts: &mut HashMap<String, usize>,
    queue: &mut VecDeque<(CrawlUrl, u32)>,
) {
    // A form may expose several intentional variants on one action path.
    // Keep the general link cap intact and bound this explicit set to eight.
    enqueue_candidates_with_variant_limit(candidates, depth, max_depth, target_host,
        target_port, include_subdomains, scope_rules, visited, path_query_counts, queue, 8);
}

fn enqueue_candidates_with_variant_limit(
    candidates: Vec<CrawlUrl>,
    depth: u32,
    max_depth: u32,
    target_host: &str,
    target_port: u16,
    include_subdomains: bool,
    scope_rules: &[ScopeRule],
    visited: &mut HashMap<CrawlUrl, u32>,
    path_query_counts: &mut HashMap<String, usize>,
    queue: &mut VecDeque<(CrawlUrl, u32)>,
    variant_limit: usize,
) {
    if depth > max_depth {
        return;
    }
    for cand in candidates {
        if !is_crawlable_asset(&cand.path) {
            continue;
        }
        let base_host = target_host.strip_prefix("www.").unwrap_or(target_host);
        let on_target = cand.host == base_host
            || cand.host == format!("www.{base_host}")
            || (include_subdomains && cand.host.ends_with(&format!(".{base_host}")));
        if !on_target || cand.port != target_port {
            continue;
        }
        // Strict live scope enforcement: NEVER enqueue anything outside active project scope!
        if !is_in_scope(
            scope_rules,
            &cand.scheme,
            &cand.host,
            cand.port,
            &cand.path,
            false,
        ) {
            continue;
        }
        if let Some(previous_depth) = visited.get_mut(&cand) {
            if depth >= *previous_depth {
                continue;
            }
            *previous_depth = depth;
        } else {
            let pk = cand.path_key();
            let q_count = path_query_counts.entry(pk).or_insert(0);
            if *q_count >= variant_limit {
                continue;
            }
            *q_count += 1;
            visited.insert(cand.clone(), depth);
        }
        // Fetch discovery documents first so sitemap locations retain their
        // starting depth. Leave terminal security probes behind application
        // pages so a small page budget can still reach real links.
        if is_crawl_discovery_metadata(&cand) {
            let insert_at = queue.iter()
                .position(|(queued, _)| !is_crawl_discovery_metadata(queued))
                .unwrap_or(queue.len());
            queue.insert(insert_at, (cand, depth));
        } else if !is_crawl_metadata(&cand) {
            let insert_at = queue.iter()
                .position(|(queued, _)| is_crawl_metadata(queued) && !is_crawl_discovery_metadata(queued))
                .unwrap_or(queue.len());
            queue.insert(insert_at, (cand, depth));
        } else {
            queue.push_back((cand, depth));
        }
    }
}

#[cfg(test)]
mod crawl_limit_tests {
    use super::*;

    #[test]
    fn security_metadata_evidence_is_bounded_and_only_links_stored_exchanges() {
        let mut report = CrawlDepthReport::default();
        let url = parse_quickscan_target("http://example.invalid/.well-known/security.txt?private=omitted").unwrap().url;
        report.record_metadata(&url, Some(404), None);
        report.record_metadata(&url.with_path("/sitemap.xml"), Some(200), Some("map"));
        for index in 0..20 {
            report.record_metadata(&url, None, Some(&format!("exchange-{index}")));
        }
        assert_eq!((report.metadata.discovery, report.metadata.other), (1, 21));
        assert_eq!(report.security_metadata_samples.len(), 16);
        assert_eq!(report.security_metadata_samples[15].exchange_id, "exchange-15");
        assert!(report.security_metadata_samples.iter().all(|sample|
            sample.path == "/.well-known/security.txt" && sample.status_code.is_none()));
    }

    #[test]
    fn page_limit_counts_only_current_queue_entries() {
        let page = CrawlUrl { scheme: "http".into(), host: "fixture.invalid".into(), port: 80,
            path: "/page".into(), query: String::new() };
        let sitemap = page.with_path("/sitemap.xml");
        let depths = HashMap::from([(page.clone(), 1), (sitemap.clone(), 0)]);
        let queue = [(page.clone(), 3), (sitemap, 0), (page, 1)];
        assert_eq!(queued_page_limit_reason("crawl", 1, queue.iter(), &depths).as_deref(),
            Some("crawl page limit of 1 reached (queued navigation URLs 1, metadata URLs 1, shallowest queued navigation depth 1)"));
        assert_eq!(queued_page_limit_reason("crawl", 1, queue[..1].iter(), &depths), None);
    }
}

#[cfg(test)]
mod progress_checkpoint_tests {
    use super::*;
    use spidertron_store::SqliteStore;
    use std::time::Duration;
    use tokio::time::Instant;

    struct Fixture {
        store: Arc<dyn ProjectStore>,
        project: String,
        events: broadcast::Sender<NodeEvent>,
        feed: broadcast::Receiver<NodeEvent>,
        runner: QuickScanRunner,
    }

    impl Fixture {
        fn new(runner: QuickScanRunner) -> Self {
            let store: Arc<dyn ProjectStore> = Arc::new(SqliteStore::open_in_memory().unwrap());
            let project = store.create_project("checkpoints", "", "fixture").unwrap().id;
            let (events, feed) = broadcast::channel(64);
            Self { store, project, events, feed, runner }
        }

        fn start_job(&self) -> QuickScanJobRecord {
            let job: QuickScanJobRecord = serde_json::from_value(serde_json::json!({
                "id": new_id(), "project_id": self.project, "target_input": "http://fixture.invalid/",
                "seed_url": "http://fixture.invalid/", "host": "fixture.invalid", "scope_rule_ids": [],
                "scope_added": false, "status": "running", "phase": "crawling", "max_pages": 10,
                "max_depth": 1, "pages_crawled": 0, "urls_discovered": 0, "findings_count": 0,
                "current_url": "", "error_text": "", "actor_name": "fixture", "actor_kind": "human",
                "task_id": null, "created_at_ms": now_ms(), "finished_at_ms": null,
            })).unwrap();
            self.runner.register_job(&self.store, &job).unwrap();
            job
        }

        fn update(&self, job: &QuickScanJobRecord, at: Instant, mutate: impl FnOnce(&mut QuickScanJobRecord)) {
            self.runner.update_job_at(self.store.as_ref(), &self.events, &job.id, at, mutate);
        }

        fn finish(&self, job: &QuickScanJobRecord, pages: u32, status: &str, error: &str, finished: Option<i64>) {
            self.runner.finish_job(self.store.as_ref(), &self.events, &job.id, pages, pages, 0, status, error.into(), finished);
        }

        /// What the trailing task does when it wakes at `at`.
        fn trailing(&self, job: &QuickScanJobRecord, at: Instant) -> Option<Instant> {
            QuickScanRunner::publish_trailing_checkpoint(
                &self.runner.jobs, &self.runner.checkpoints, &self.runner.progress, self.store.as_ref(),
                &self.events, &job.id, self.runner.checkpoint_interval, at)
        }

        fn saved(&self, job: &QuickScanJobRecord) -> QuickScanJobRecord {
            serde_json::from_str(&self.store.crawl_report(&job.project_id, &job.id).unwrap().unwrap()).unwrap()
        }

        fn live(&self, job: &QuickScanJobRecord) -> QuickScanJobRecord {
            self.runner.get_job(&job.project_id, &job.id).unwrap()
        }

        fn published(&mut self) -> Vec<QuickScanJobRecord> {
            let mut jobs = Vec::new();
            while let Ok(event) = self.feed.try_recv() {
                if let NodeEvent::QuickScanUpdated(job) = event {
                    jobs.push(job);
                }
            }
            jobs
        }

        /// Updates, saved reports and events so far.
        fn work(&self) -> (u64, u64, u64) {
            let stats = self.runner.progress_stats();
            (stats.updates, stats.report_saves, stats.events)
        }

        fn task_scheduled(&self, job: &QuickScanJobRecord) -> bool {
            self.runner.checkpoints.lock().unwrap().get(&job.id).is_some_and(|checkpoint| checkpoint.scheduled)
        }
    }

    // These tests never yield, so a scheduled trailing task cannot run on their
    // current-thread runtime. They call its publication step with explicit times.
    #[tokio::test]
    async fn running_progress_coalesces_into_one_trailing_checkpoint_per_interval() {
        let mut fixture = Fixture::new(QuickScanRunner::new());
        let job = fixture.start_job();
        let interval = PROGRESS_CHECKPOINT_INTERVAL;
        let moment = Duration::from_millis(1);
        let start = Instant::now();

        // The first update publishes. The burst behind it shares one trailing checkpoint.
        for page in 1..=1000 {
            fixture.update(&job, start, |job| job.pages_crawled = page);
        }
        assert_eq!(fixture.work(), (1000, 2, 1));
        assert!(fixture.task_scheduled(&job));
        assert_eq!((fixture.saved(&job).pages_crawled, fixture.live(&job).pages_crawled), (1, 1000));
        assert_eq!(fixture.published().iter().map(|job| job.pages_crawled).collect::<Vec<_>>(), [1]);
        // Waking early changes nothing. At the deadline the task publishes the latest record.
        assert_eq!(fixture.trailing(&job, start + interval - moment), Some(start + interval));
        assert_eq!(fixture.work(), (1000, 2, 1));
        assert_eq!(fixture.trailing(&job, start + interval), None);
        assert_eq!(fixture.work(), (1000, 3, 2));
        assert!(!fixture.task_scheduled(&job));
        assert_eq!(fixture.saved(&job).pages_crawled, 1000);
        assert_eq!(fixture.published().iter().map(|job| job.pages_crawled).collect::<Vec<_>>(), [1000]);

        // An update one interval after the last snapshot publishes without a task.
        fixture.update(&job, start + interval * 2, |job| job.pages_crawled = 1001);
        assert_eq!(fixture.work(), (1001, 4, 3));
        assert!(!fixture.task_scheduled(&job));

        // A phase change publishes inside the interval and restarts it for later progress.
        let changed = start + interval * 2 + moment;
        fixture.update(&job, changed, |job| job.pages_crawled = 1002);
        assert!(fixture.task_scheduled(&job));
        fixture.update(&job, changed, |job| job.phase = "auditing".into());
        fixture.update(&job, changed, |job| job.audit_requests_sent = 7);
        assert_eq!(fixture.work(), (1004, 5, 4));
        let report = fixture.saved(&job);
        assert_eq!((report.phase.as_str(), report.pages_crawled, report.audit_requests_sent), ("auditing", 1002, 0));
        // The task scheduled before the phase change wakes a moment early and waits.
        assert_eq!(fixture.trailing(&job, start + interval * 3), Some(changed + interval));
        assert_eq!(fixture.work(), (1004, 5, 4));
        assert_eq!(fixture.trailing(&job, changed + interval), None);
        assert_eq!(fixture.work(), (1004, 6, 5));
        assert_eq!(fixture.saved(&job).audit_requests_sent, 7);

        // A task that finds nothing new clears itself, and later progress schedules another.
        let later = changed + interval + moment;
        fixture.update(&job, later, |job| job.audit_requests_sent = 8);
        fixture.update(&job, later, |job| job.phase = "crawling".into());
        assert_eq!(fixture.work(), (1006, 7, 6));
        assert!(fixture.task_scheduled(&job));
        assert_eq!(fixture.trailing(&job, later + interval), None);
        assert_eq!(fixture.work(), (1006, 7, 6));
        assert!(!fixture.task_scheduled(&job));
        fixture.update(&job, later + moment, |job| job.audit_requests_sent = 9);
        assert!(fixture.task_scheduled(&job));

        // A terminal state publishes at once and leaves the pending task nothing to add.
        fixture.finish(&job, 1003, "completed", "", Some(now_ms()));
        assert_eq!(fixture.work(), (1008, 8, 7));
        assert!(fixture.runner.checkpoints.lock().unwrap().is_empty());
        assert_eq!(fixture.trailing(&job, later + interval * 4), None);
        assert_eq!(fixture.work(), (1008, 8, 7));
        let last = fixture.published().pop().unwrap();
        assert_eq!((last.status.as_str(), last.pages_crawled, last.audit_requests_sent), ("completed", 1003, 9));
        let report = fixture.saved(&job);
        assert_eq!(serde_json::to_value(&report).unwrap(), serde_json::to_value(fixture.live(&job)).unwrap());
        assert!(report.finished_at_ms.is_some() && fixture.runner.progress_stats().report_bytes > 0);
    }

    #[tokio::test]
    async fn paused_jobs_and_graceful_stops_do_not_wait_for_a_checkpoint() {
        let mut fixture = Fixture::new(QuickScanRunner::new());
        let start = Instant::now();

        // A pause leaves the job unfinished and still has to reach the store immediately.
        let paused = fixture.start_job();
        fixture.update(&paused, start, |job| job.pages_crawled = 1);
        fixture.update(&paused, start, |job| job.pages_crawled = 2);
        fixture.finish(&paused, 3, "paused", "scope revoked", None);
        let report = fixture.saved(&paused);
        assert_eq!((report.status.as_str(), report.pages_crawled, report.error_text.as_str(), report.finished_at_ms),
            ("paused", 3, "scope revoked", None));
        assert_eq!(fixture.published().last().unwrap().status, "paused");
        assert_eq!(fixture.work(), (3, 3, 2));
        assert_eq!(fixture.trailing(&paused, start + PROGRESS_CHECKPOINT_INTERVAL), None);
        assert_eq!(fixture.work(), (3, 3, 2));
        assert!(fixture.published().is_empty());
        // A late update to a paused job cannot be deferred.
        fixture.update(&paused, start, |job| job.audit_checks_skipped = 4);
        assert_eq!(fixture.saved(&paused).audit_checks_skipped, 4);

        // A graceful stop saves progress that is still waiting for its checkpoint.
        let stopping = fixture.start_job();
        fixture.update(&stopping, start, |job| job.pages_crawled = 4);
        fixture.update(&stopping, start, |job| job.pages_crawled = 5);
        assert_eq!(fixture.saved(&stopping).pages_crawled, 4);
        assert_eq!(fixture.runner.checkpoint_pending_reports(), 1);
        let report = fixture.saved(&stopping);
        assert_eq!((report.status.as_str(), report.pages_crawled), ("running", 5));
    }

    #[tokio::test]
    async fn caller_owned_stores_and_zero_intervals_publish_every_update() {
        // The trailing task can only write through the runner's own store handle.
        let mut fixture = Fixture::new(QuickScanRunner::new());
        let other: Arc<dyn ProjectStore> = Arc::new(SqliteStore::open_in_memory().unwrap());
        fixture.runner.restore(other);
        let job = fixture.start_job();
        let start = Instant::now();
        for page in 1..=5 {
            fixture.update(&job, start, |job| job.pages_crawled = page);
            assert_eq!(fixture.saved(&job).pages_crawled, page);
        }
        assert_eq!(fixture.published().len(), 5);
        assert!(!fixture.task_scheduled(&job));

        let mut fixture = Fixture::new(QuickScanRunner::new().with_progress_interval(Duration::ZERO));
        let job = fixture.start_job();
        for page in 1..=5 {
            fixture.update(&job, start, |job| job.pages_crawled = page);
            assert_eq!(fixture.saved(&job).pages_crawled, page);
        }
        assert_eq!(fixture.work(), (5, 6, 5));
        assert_eq!(fixture.published().len(), 5);
        assert!(!fixture.task_scheduled(&job));
    }

    #[test]
    fn updates_outside_a_runtime_publish_immediately() {
        let mut fixture = Fixture::new(QuickScanRunner::new());
        let job = fixture.start_job();
        let start = Instant::now();
        for page in 1..=3 {
            fixture.update(&job, start, |job| job.pages_crawled = page);
            assert_eq!(fixture.saved(&job).pages_crawled, page);
        }
        assert_eq!(fixture.published().len(), 3);
    }

    #[tokio::test]
    async fn scheduled_task_publishes_coalesced_progress() {
        let mut fixture = Fixture::new(QuickScanRunner::new().with_progress_interval(Duration::from_millis(20)));
        let job = fixture.start_job();
        let start = Instant::now();
        fixture.update(&job, start, |job| job.pages_crawled = 1);
        fixture.update(&job, start, |job| job.pages_crawled = 2);
        fixture.update(&job, start, |job| job.pages_crawled = 3);
        assert_eq!((fixture.work(), fixture.saved(&job).pages_crawled), ((3, 2, 1), 1));
        // Wait for the task itself. The deadline only bounds a broken build.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while fixture.saved(&job).pages_crawled != 3 {
            assert!(std::time::Instant::now() < deadline, "trailing checkpoint never published");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(fixture.work(), (3, 3, 2));
        assert!(!fixture.task_scheduled(&job));
        assert_eq!(fixture.published().iter().map(|job| job.pages_crawled).collect::<Vec<_>>(), [1, 3]);

        // A task that is still waiting does not keep the store open once the runner is gone.
        let later = Instant::now() + Duration::from_secs(60);
        fixture.update(&job, later, |job| job.pages_crawled = 4);
        fixture.update(&job, later, |job| job.pages_crawled = 5);
        assert!(fixture.task_scheduled(&job));
        let store = Arc::downgrade(&fixture.store);
        drop(fixture);
        assert!(store.upgrade().is_none());
    }
}
