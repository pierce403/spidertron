//! Interactive, project-bound browser sessions (R2).
//!
//! Each session is a disposable headless Chrome started by the same launcher as browser
//! Quickscan: an isolated temporary profile, a deny-all loopback proxy gate, and CDP Fetch
//! interception of every request. A background pump answers each paused request through the
//! session's project: live Include scope, the session request budget and rate, resource
//! pools and agent scope confinement apply, and the request is sent and recorded by the same
//! raw Replay path as other node traffic, attributed to whoever drove the action that caused
//! it. Requests that fail a gate are refused before any network traffic and listed in the
//! session's network log.
//!
//! The caller drives the page with actions (navigate, click, fill, ...). Element references
//! come from a snapshot taken in an isolated JavaScript world, so page scripts cannot see or
//! alter them, and the page's DOM is never annotated.

use crate::browser_crawl::{fulfill_raw_response, launch_chrome, CdpClient, ChromeLaunch, ChromeProcess};
use crate::events::NodeEvent;
use crate::pools::{global_pool_manager, PoolOutcomeAction, RequestRateGate};
use crate::replay::{send_raw_request_direct, ReplayRequestParams};
use crate::wire::WireReadLimits;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Serialize;
use serde_json::{json, Value};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, TrafficSource};
use spidertron_core::browser::{build_snapshot_tree, parse_key_combo, RawElement, SnapshotLimits};
use spidertron_core::crawl::parse_quickscan_target;
use spidertron_core::scope::is_in_scope;
use spidertron_store::ProjectStore;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, watch, Semaphore};
use tokio::task::{AbortHandle, JoinHandle};

/// Most live browser sessions on one node.
pub const MAX_BROWSER_SESSIONS: usize = 4;
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 15 * 60;
pub const DEFAULT_MAX_REQUESTS: u32 = 2_000;
pub const MAX_MAX_REQUESTS: u32 = 50_000;
const PROFILE_PREFIX: &str = "spidertron-browser-session-";
const PID_FILE: &str = "spidertron-session.json";
const WORLD_NAME: &str = "spidertron-agent";
const MAX_NETWORK_ENTRIES: usize = 1_000;
const MAX_CONSOLE_ENTRIES: usize = 500;
const MAX_ACTION_ENTRIES: usize = 500;
const MAX_DIALOG_ENTRIES: usize = 100;
const MAX_DOWNLOADS: usize = 100;
const MAX_CLOSED_SUMMARIES: usize = 20;
const MAX_REQUEST_BODY: usize = 8 * 1024 * 1024;
const MAX_DOWNLOAD_READ: u64 = 16 * 1024 * 1024;
const MAX_EVAL_SOURCE: usize = 64 * 1024;
const MAX_EVAL_RESULT: usize = 256 * 1024;
const MAX_HTML_CHARS: usize = 2 * 1024 * 1024;
const CONCURRENT_REQUESTS: usize = 8;

#[derive(Debug, Clone)]
pub struct BrowserError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl BrowserError {
    pub fn bad(message: impl Into<String>) -> Self {
        Self { status: 400, code: "bad_request", message: message.into() }
    }
    fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self { status: 409, code, message: message.into() }
    }
    fn gone() -> Self {
        Self { status: 410, code: "session_closed", message: "the browser session is closed".into() }
    }
    fn internal(message: impl Into<String>) -> Self {
        Self { status: 500, code: "browser_error", message: message.into() }
    }
    fn timeout(message: impl Into<String>) -> Self {
        Self { status: 504, code: "browser_timeout", message: message.into() }
    }
}

impl std::fmt::Display for BrowserError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

/// Who created a session. Only the owner, or an admin, may drive it.
#[derive(Debug, Clone, Serialize)]
pub struct SessionOwner {
    pub principal: String,
    pub token_id: Option<String>,
    pub actor_name: String,
    pub actor_kind: String,
}

/// The caller of one action. Requests the page sends while that action is current carry its
/// attribution and ID.
#[derive(Debug, Clone)]
pub struct ActionCtx {
    pub action_id: String,
    pub attribution: ActorAttribution,
}

impl ActionCtx {
    pub fn new(attribution: ActorAttribution) -> Self {
        Self { action_id: new_id(), attribution }
    }
}

#[derive(Debug, Clone, Default)]
pub struct BrowserCreateOptions {
    pub name: Option<String>,
    pub viewport_width: Option<u32>,
    pub viewport_height: Option<u32>,
    pub idle_timeout_secs: Option<u64>,
    pub max_requests: Option<u32>,
    pub requests_per_second: Option<f64>,
    pub pool_id: Option<String>,
    pub allow_script: bool,
    /// A Session/Identity profile whose stored cookies are loaded into the browser.
    pub identity_session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkEntry {
    pub seq: u64,
    pub action_id: String,
    pub method: String,
    pub url: String,
    pub resource_type: String,
    /// `sent`, `blocked` (refused before any traffic) or `failed` (sent attempt with no response).
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exchange_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub started_at_ms: i64,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConsoleEntry {
    pub seq: u64,
    pub level: String,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub at_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DialogEntry {
    pub seq: u64,
    pub kind: String,
    pub message: String,
    pub default_prompt: String,
    pub url: String,
    pub opened_at_ms: i64,
    /// `open`, `accepted` or `dismissed`.
    pub outcome: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadEntry {
    pub guid: String,
    pub url: String,
    pub suggested_filename: String,
    pub state: String,
    pub received_bytes: u64,
    pub total_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exchange_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActionEntry {
    pub action_id: String,
    pub op: String,
    pub summary: String,
    pub actor_name: String,
    pub actor_kind: String,
    pub attribution_basis: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    pub started_at_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthenticatorInfo {
    pub authenticator_id: String,
    pub protocol: String,
    pub transport: String,
    pub has_resident_key: bool,
    pub has_user_verification: bool,
    pub is_user_verified: bool,
}

struct Screenshot {
    png: Vec<u8>,
    captured_at_ms: i64,
}

#[derive(Default)]
struct Counters {
    sent: u64,
    blocked: u64,
    failed: u64,
}

struct SessionState {
    last_activity: Instant,
    last_activity_ms: i64,
    current_action: ActionCtx,
    actions: VecDeque<ActionEntry>,
    network: VecDeque<NetworkEntry>,
    network_seq: u64,
    counters: Counters,
    blocked_by_reason: HashMap<String, u64>,
    console: VecDeque<ConsoleEntry>,
    console_seq: u64,
    dialogs: VecDeque<DialogEntry>,
    dialog_seq: u64,
    pending_dialog: Option<u64>,
    downloads: Vec<DownloadEntry>,
    world_ctx: Option<i64>,
    ref_high_water: u64,
    url: String,
    title: String,
    last_network_activity: Instant,
    screenshot: Option<Screenshot>,
    authenticators: Vec<AuthenticatorInfo>,
    webauthn_enabled: bool,
    crashed: Option<String>,
}

struct ProcessHandles {
    child: tokio::process::Child,
    gate: JoinHandle<()>,
    writer: JoinHandle<()>,
    reader: JoinHandle<()>,
    pump: Option<JoinHandle<()>>,
}

pub struct InteractiveSession {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub owner: SessionOwner,
    pub created_at_ms: i64,
    pub idle_timeout: Duration,
    pub max_requests: u32,
    pub requests_per_second: Option<f64>,
    pub pool_id: Option<String>,
    pub allow_script: bool,
    pub viewport: (u32, u32),
    pub identity_session_id: Option<String>,
    pub chrome_pid: Option<u32>,
    pub profile_dir: PathBuf,
    client: CdpClient,
    cdp_session: String,
    target_id: String,
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    rate_gate: Option<RequestRateGate>,
    requests_reserved: AtomicU32,
    in_flight: AtomicUsize,
    dialog_tx: watch::Sender<u64>,
    closed: AtomicBool,
    close_reason: Mutex<Option<String>>,
    action_lock: tokio::sync::Mutex<()>,
    state: Mutex<SessionState>,
    process: Mutex<Option<ProcessHandles>>,
}

fn bounded_push<T>(queue: &mut VecDeque<T>, item: T, max: usize) {
    if queue.len() >= max {
        queue.pop_front();
    }
    queue.push_back(item);
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max).collect();
        out.push('…');
        out
    }
}

/// The request target exactly as Chrome serialized it (path and query, no fragment).
fn raw_request_target(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let rest = rest.split('#').next().unwrap_or(rest);
    match rest.find(['/', '?']) {
        Some(i) if rest[i..].starts_with('?') => format!("/{}", &rest[i..]),
        Some(i) => rest[i..].to_string(),
        None => "/".into(),
    }
}

/// Where a request may go: an explicit scheme, a parseable host, and project Include scope.
fn scope_verdict(store: &dyn ProjectStore, project_id: &str, url: &str) -> Result<spidertron_core::crawl::CrawlUrl, String> {
    let lowered = url.to_ascii_lowercase();
    if !(lowered.starts_with("http://") || lowered.starts_with("https://")) {
        return Err("unsupported_scheme".into());
    }
    let target = parse_quickscan_target(url).map_err(|_| "unparseable_url".to_string())?.url;
    let rules = store.list_scope_rules(project_id).map_err(|_| "scope_unreadable".to_string())?;
    if !is_in_scope(&rules, &target.scheme, &target.host, target.port, &target.path, false) {
        return Err("out_of_scope".into());
    }
    Ok(target)
}

impl InteractiveSession {
    fn st(&self) -> std::sync::MutexGuard<'_, SessionState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn ensure_live(&self) -> Result<(), BrowserError> {
        if self.is_closed() {
            return Err(BrowserError::gone());
        }
        if let Some(reason) = self.st().crashed.clone() {
            return Err(BrowserError { status: 410, code: "browser_crashed", message: format!("the browser stopped: {reason}") });
        }
        Ok(())
    }

    fn ensure_no_dialog(&self) -> Result<(), BrowserError> {
        let st = self.st();
        if let Some(seq) = st.pending_dialog {
            let message = st.dialogs.iter().find(|d| d.seq == seq).map(|d| format!("{} \"{}\"", d.kind, truncate_chars(&d.message, 80))).unwrap_or_default();
            return Err(BrowserError::conflict("dialog_open", format!(
                "a JavaScript dialog is open ({message}); accept or dismiss it first")));
        }
        Ok(())
    }

    /// Start an action: it becomes current for attribution, the idle clock restarts, and it is
    /// added to the session log.
    pub fn begin_action(&self, ctx: &ActionCtx, op: &str, summary: impl Into<String>) {
        let mut st = self.st();
        st.last_activity = Instant::now();
        st.last_activity_ms = now_ms();
        st.current_action = ctx.clone();
        let entry = ActionEntry {
            action_id: ctx.action_id.clone(),
            op: op.to_string(),
            summary: truncate_chars(&summary.into(), 300),
            actor_name: ctx.attribution.actor_name.clone(),
            actor_kind: ctx.attribution.actor_kind.as_str().to_string(),
            attribution_basis: ctx.attribution.basis.as_str().to_string(),
            task_id: ctx.attribution.task_id.clone(),
            started_at_ms: now_ms(),
            finished_at_ms: None,
            ok: None,
            error: None,
        };
        bounded_push(&mut st.actions, entry, MAX_ACTION_ENTRIES);
    }

    pub fn finish_action(&self, ctx: &ActionCtx, error: Option<&str>) {
        let mut st = self.st();
        st.last_activity = Instant::now();
        st.last_activity_ms = now_ms();
        if let Some(entry) = st.actions.iter_mut().rev().find(|a| a.action_id == ctx.action_id) {
            entry.finished_at_ms = Some(now_ms());
            entry.ok = Some(error.is_none());
            entry.error = error.map(|e| truncate_chars(e, 300));
        }
    }

    /// Network entries recorded for one action so far.
    pub fn action_requests(&self, action_id: &str) -> Vec<NetworkEntry> {
        self.st().network.iter().filter(|n| n.action_id == action_id).cloned().collect()
    }

    pub fn idle_for(&self) -> Duration {
        self.st().last_activity.elapsed()
    }

    pub fn summary(&self) -> Value {
        let st = self.st();
        json!({
            "id": self.id,
            "project_id": self.project_id,
            "name": self.name,
            "state": if self.is_closed() { "closed" } else if st.crashed.is_some() { "crashed" } else { "live" },
            "owner": self.owner,
            "created_at_ms": self.created_at_ms,
            "last_activity_ms": st.last_activity_ms,
            "idle_timeout_secs": self.idle_timeout.as_secs(),
            "url": st.url,
            "title": st.title,
            "viewport": {"width": self.viewport.0, "height": self.viewport.1},
            "allow_script": self.allow_script,
            "identity_session_id": self.identity_session_id,
            "max_requests": self.max_requests,
            "requests_used": self.requests_reserved.load(Ordering::SeqCst),
            "requests_per_second": self.requests_per_second,
            "pool_id": self.pool_id,
            "requests_sent": st.counters.sent,
            "requests_blocked": st.counters.blocked,
            "requests_failed": st.counters.failed,
            "blocked_by_reason": st.blocked_by_reason,
            "pending_dialog": st.pending_dialog.and_then(|seq| st.dialogs.iter().find(|d| d.seq == seq).cloned()),
            "has_screenshot": st.screenshot.is_some(),
            "screenshot_at_ms": st.screenshot.as_ref().map(|s| s.captured_at_ms),
            "authenticators": st.authenticators,
            "crashed": st.crashed,
            "close_reason": self.close_reason.lock().unwrap().clone(),
            "chrome_pid": self.chrome_pid,
            "profile_dir": self.profile_dir.display().to_string(),
        })
    }

    pub fn network(&self, after: u64, limit: usize) -> Value {
        let st = self.st();
        let entries: Vec<&NetworkEntry> = st.network.iter().filter(|n| n.seq > after).take(limit.clamp(1, MAX_NETWORK_ENTRIES)).collect();
        json!({"entries": entries, "latest_seq": st.network_seq, "requests_sent": st.counters.sent,
            "requests_blocked": st.counters.blocked, "requests_failed": st.counters.failed,
            "blocked_by_reason": st.blocked_by_reason})
    }

    pub fn console(&self, after: u64) -> Value {
        let st = self.st();
        let entries: Vec<&ConsoleEntry> = st.console.iter().filter(|c| c.seq > after).collect();
        json!({"entries": entries, "latest_seq": st.console_seq})
    }

    pub fn dialogs(&self) -> Value {
        let st = self.st();
        json!({"dialogs": st.dialogs, "pending": st.pending_dialog.and_then(|seq| st.dialogs.iter().find(|d| d.seq == seq).cloned())})
    }

    pub fn actions(&self) -> Value {
        json!({"actions": self.st().actions})
    }

    pub fn downloads(&self) -> Value {
        json!({"downloads": self.st().downloads})
    }

    pub fn latest_screenshot(&self) -> Option<(String, i64)> {
        self.st().screenshot.as_ref().map(|s| (STANDARD.encode(&s.png), s.captured_at_ms))
    }

    async fn cdp(&self, method: &str, params: Value) -> Result<Value, BrowserError> {
        self.client.call(Some(&self.cdp_session), method, params).await.map_err(BrowserError::internal)
    }

    /// Run a CDP command that might open a JavaScript dialog. It keeps running in the
    /// background if a dialog opens; the caller hears about the dialog instead of waiting.
    async fn guarded<F, T>(&self, fut: F, timeout: Duration) -> Result<Option<T>, BrowserError>
    where
        F: Future<Output = Result<T, String>> + Send + 'static,
        T: Send + 'static,
    {
        let mut dialogs = self.dialog_tx.subscribe();
        dialogs.borrow_and_update();
        let handle = tokio::spawn(fut);
        tokio::select! {
            joined = handle => match joined {
                Ok(Ok(value)) => Ok(Some(value)),
                Ok(Err(error)) => Err(BrowserError::internal(error)),
                Err(error) => Err(BrowserError::internal(error.to_string())),
            },
            _ = dialogs.changed() => Ok(None),
            _ = tokio::time::sleep(timeout) => Err(BrowserError::timeout("the browser did not finish the action in time")),
        }
    }

    async fn world_context(&self) -> Result<i64, BrowserError> {
        if let Some(id) = self.st().world_ctx {
            return Ok(id);
        }
        let created = self.cdp("Page.createIsolatedWorld", json!({
            "frameId": self.target_id, "worldName": WORLD_NAME, "grantUniveralAccess": false,
        })).await?;
        let id = created["executionContextId"].as_i64().ok_or_else(|| BrowserError::internal("Chrome did not create the isolated world"))?;
        self.st().world_ctx = Some(id);
        Ok(id)
    }

    /// Call the page agent in the isolated world. `call` is an expression over
    /// `__spidertronAgent`.
    async fn world_call(&self, call: &str, timeout: Duration) -> Result<Value, BrowserError> {
        self.ensure_no_dialog()?;
        for attempt in 0..3 {
            let ctx = self.world_context().await?;
            let base = self.st().ref_high_water;
            let expression = format!(
                "(() => {{ {install} try {{ return {{ok: true, value: ({call})}}; }} catch (e) {{ return {{ok: false, error: String(e && e.message || e)}}; }} }})()",
                install = AGENT_JS.replace("__BASE__", &base.to_string()),
            );
            let result = self.client.call_timeout(Some(&self.cdp_session), "Runtime.evaluate",
                json!({"expression": expression, "contextId": ctx, "returnByValue": true}), timeout).await;
            match result {
                Err(error) if attempt < 2 && (error.contains("context") || error.contains("Execution context")) => {
                    {
                        let mut st = self.st();
                        if st.world_ctx == Some(ctx) { st.world_ctx = None; }
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
                Err(error) => {
                    if self.st().pending_dialog.is_some() {
                        self.ensure_no_dialog()?;
                    }
                    return Err(BrowserError::internal(error));
                }
                Ok(result) => {
                    if let Some(details) = result.get("exceptionDetails") {
                        return Err(BrowserError::internal(format!("page agent failed: {}", details["text"].as_str().unwrap_or("exception"))));
                    }
                    let value = &result["result"]["value"];
                    if value["ok"] == true {
                        return Ok(value["value"].clone());
                    }
                    return Err(BrowserError::bad(value["error"].as_str().unwrap_or("page agent error").to_string()));
                }
            }
        }
        Err(BrowserError::internal("the page kept navigating; try again"))
    }

    /// Wait until no request is in flight for `quiet`, a dialog opens, or `max` passes. The
    /// quiet period counts from the call at the earliest, so requests a page starts just after
    /// an input event (a click handler's fetch) are seen and attributed to that action.
    async fn settle(&self, quiet: Duration, max: Duration) {
        let start = Instant::now();
        let deadline = start + max;
        loop {
            let last = self.st().last_network_activity.max(start);
            let idle = self.in_flight.load(Ordering::SeqCst) == 0 && last.elapsed() >= quiet;
            if idle || Instant::now() >= deadline || self.st().pending_dialog.is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn action_result(&self, ctx: &ActionCtx, mut extra: Value) -> Value {
        let requests = self.action_requests(&ctx.action_id);
        let st = self.st();
        if let Some(obj) = extra.as_object_mut() {
            obj.insert("action_id".into(), json!(ctx.action_id));
            obj.insert("url".into(), json!(st.url));
            obj.insert("requests".into(), json!(requests));
            obj.insert("dialog".into(), json!(st.pending_dialog.and_then(|seq| st.dialogs.iter().find(|d| d.seq == seq).cloned())));
        }
        extra
    }

    async fn wait_for_load(&self, timeout: Duration) -> Result<(), BrowserError> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.st().pending_dialog.is_some() {
                return Ok(());
            }
            if let Ok(state) = self.world_call("__spidertronAgent.ready()", Duration::from_secs(5)).await {
                if state["ready_state"] == "complete" {
                    let mut st = self.st();
                    st.url = state["url"].as_str().unwrap_or_default().to_string();
                    st.title = state["title"].as_str().unwrap_or_default().to_string();
                    break;
                }
            }
            if Instant::now() >= deadline {
                return Err(BrowserError::timeout("the page did not finish loading in time"));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        self.settle(Duration::from_millis(500), remaining.min(Duration::from_secs(10))).await;
        Ok(())
    }

    async fn refresh_location(&self) {
        if self.st().pending_dialog.is_some() {
            return;
        }
        if let Ok(state) = self.world_call("__spidertronAgent.ready()", Duration::from_secs(3)).await {
            let mut st = self.st();
            st.url = state["url"].as_str().unwrap_or_default().to_string();
            st.title = state["title"].as_str().unwrap_or_default().to_string();
        }
    }

    pub async fn navigate(&self, ctx: &ActionCtx, url: &str, wait: &str, timeout_ms: Option<u64>) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        self.ensure_no_dialog()?;
        let _lock = self.action_lock.lock().await;
        let timeout = Duration::from_millis(timeout_ms.unwrap_or(15_000).clamp(500, 60_000));
        if url.len() > 32 * 1024 {
            return Err(BrowserError::bad("URL is too long"));
        }
        scope_verdict(self.store.as_ref(), &self.project_id, url).map_err(|reason| match reason.as_str() {
            "out_of_scope" => BrowserError { status: 403, code: "out_of_scope", message: format!("{url} is outside this project's Include scope; add a scope rule first") },
            "unsupported_scheme" => BrowserError::bad("only http:// and https:// URLs can be opened"),
            other => BrowserError::bad(format!("cannot open {url}: {other}")),
        })?;
        let client = self.client.clone();
        let session = self.cdp_session.clone();
        let url_owned = url.to_string();
        let navigated = self.guarded(async move {
            client.call_timeout(Some(&session), "Page.navigate", json!({"url": url_owned}), Duration::from_secs(60)).await
        }, timeout).await?;
        if let Some(result) = &navigated {
            if let Some(error) = result["errorText"].as_str().filter(|e| !e.is_empty()) {
                let reason = self.st().network.iter().rev().find(|n| n.action_id == ctx.action_id && n.url == url)
                    .and_then(|n| n.reason.clone());
                return Err(BrowserError { status: 502, code: "navigation_failed", message: match reason {
                    Some(r) => format!("navigation failed ({error}): {r}"),
                    None => format!("navigation failed: {error}"),
                }});
            }
        }
        if navigated.is_some() && wait != "none" {
            self.wait_for_load(timeout).await?;
            if wait == "networkidle" {
                self.settle(Duration::from_millis(1000), Duration::from_secs(10)).await;
            }
        }
        self.refresh_location().await;
        Ok(self.action_result(ctx, json!({"ok": true})))
    }

    pub async fn snapshot(&self, ctx: &ActionCtx, include_html: bool, max_html_chars: Option<usize>) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        let _lock = self.action_lock.lock().await;
        let html_chars = if include_html { max_html_chars.unwrap_or(256 * 1024).clamp(1, MAX_HTML_CHARS) } else { 0 };
        let raw = self.world_call(&format!("__spidertronAgent.snapshot({})", json!({"max_elements": 5000, "html_chars": html_chars})), Duration::from_secs(20)).await?;
        let elements: Vec<RawElement> = serde_json::from_value(raw["elements"].clone())
            .map_err(|e| BrowserError::internal(format!("snapshot was not readable: {e}")))?;
        let tree = build_snapshot_tree(&elements, SnapshotLimits::default());
        let mut st = self.st();
        if let Some(max_ref) = raw["max_ref"].as_u64() {
            st.ref_high_water = st.ref_high_water.max(max_ref);
        }
        st.url = raw["url"].as_str().unwrap_or_default().to_string();
        st.title = raw["title"].as_str().unwrap_or_default().to_string();
        drop(st);
        Ok(self.action_result(ctx, json!({
            "title": raw["title"],
            "tree": tree,
            "elements_scanned": elements.len(),
            "elements_truncated": raw["truncated"],
            "iframes": raw["iframes"],
            "html": raw["html"],
            "html_chars": raw["html_length"],
        })))
    }

    pub async fn screenshot(&self, ctx: &ActionCtx, full_page: bool) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        self.ensure_no_dialog()?;
        let _lock = self.action_lock.lock().await;
        let mut params = json!({"format": "png"});
        if full_page {
            let metrics = self.cdp("Page.getLayoutMetrics", json!({})).await?;
            let size = &metrics["cssContentSize"];
            let width = size["width"].as_f64().unwrap_or(self.viewport.0 as f64).clamp(1.0, 8192.0);
            let height = size["height"].as_f64().unwrap_or(self.viewport.1 as f64).clamp(1.0, 16384.0);
            params = json!({"format": "png", "captureBeyondViewport": true,
                "clip": {"x": 0, "y": 0, "width": width, "height": height, "scale": 1}});
        }
        let shot = self.client.call_timeout(Some(&self.cdp_session), "Page.captureScreenshot", params, Duration::from_secs(30)).await
            .map_err(BrowserError::internal)?;
        let data = shot["data"].as_str().ok_or_else(|| BrowserError::internal("Chrome returned no screenshot"))?;
        let png = STANDARD.decode(data).map_err(|e| BrowserError::internal(e.to_string()))?;
        let at = now_ms();
        let bytes = png.len();
        self.st().screenshot = Some(Screenshot { png, captured_at_ms: at });
        Ok(self.action_result(ctx, json!({"png_base64": data, "bytes": bytes, "captured_at_ms": at})))
    }

    fn target_json(reference: Option<&str>, selector: Option<&str>) -> Result<String, BrowserError> {
        match (reference.filter(|s| !s.is_empty()), selector.filter(|s| !s.is_empty())) {
            (Some(r), None) => Ok(json!({"ref": r}).to_string()),
            (None, Some(s)) if s.len() <= 4096 => Ok(json!({"selector": s}).to_string()),
            (None, Some(_)) => Err(BrowserError::bad("selector is too long")),
            (Some(_), Some(_)) => Err(BrowserError::bad("give either an element ref or a selector, not both")),
            (None, None) => Err(BrowserError::bad("give an element ref (from a snapshot) or a CSS selector")),
        }
    }

    async fn mouse_click(&self, x: f64, y: f64, button: &str, count: u32) -> Result<bool, BrowserError> {
        let client = self.client.clone();
        let session = self.cdp_session.clone();
        let button = button.to_string();
        let done = self.guarded(async move {
            client.call(Some(&session), "Input.dispatchMouseEvent", json!({"type": "mouseMoved", "x": x, "y": y})).await?;
            for i in 1..=count {
                client.call(Some(&session), "Input.dispatchMouseEvent", json!({"type": "mousePressed", "x": x, "y": y, "button": button, "buttons": 1, "clickCount": i})).await?;
                client.call(Some(&session), "Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": x, "y": y, "button": button, "buttons": 0, "clickCount": i})).await?;
            }
            Ok(())
        }, Duration::from_secs(15)).await?;
        Ok(done.is_none())
    }

    pub async fn click(&self, ctx: &ActionCtx, reference: Option<&str>, selector: Option<&str>, button: Option<&str>, click_count: Option<u32>, force: bool) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        let target = Self::target_json(reference, selector)?;
        let button = match button.unwrap_or("left") {
            b @ ("left" | "right" | "middle") => b,
            other => return Err(BrowserError::bad(format!("unknown mouse button `{other}`"))),
        };
        let count = click_count.unwrap_or(1).clamp(1, 3);
        let _lock = self.action_lock.lock().await;
        let point = self.world_call(&format!("__spidertronAgent.point({target})"), Duration::from_secs(10)).await?;
        let element = point["element"].as_str().unwrap_or_default().to_string();
        let method;
        if point["visible"] != true {
            if !force {
                return Err(BrowserError::conflict("not_visible", format!("{element} has no visible box; pass force to click it with a DOM click")));
            }
            self.world_call(&format!("__spidertronAgent.domClick({target})"), Duration::from_secs(10)).await?;
            method = "dom";
        } else if point["hittable"] != true && !force {
            return Err(BrowserError::conflict("covered", format!("{element} is covered by {}; pass force to click it with a DOM click",
                point["covered_by"].as_str().unwrap_or("another element"))));
        } else if point["hittable"] != true {
            self.world_call(&format!("__spidertronAgent.domClick({target})"), Duration::from_secs(10)).await?;
            method = "dom";
        } else {
            let x = point["x"].as_f64().unwrap_or_default();
            let y = point["y"].as_f64().unwrap_or_default();
            self.mouse_click(x, y, button, count).await?;
            method = "mouse";
        }
        self.settle(Duration::from_millis(300), Duration::from_secs(3)).await;
        self.refresh_location().await;
        Ok(self.action_result(ctx, json!({"ok": true, "element": element, "method": method})))
    }

    pub async fn fill(&self, ctx: &ActionCtx, reference: Option<&str>, selector: Option<&str>, value: &str) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        let target = Self::target_json(reference, selector)?;
        if value.len() > 64 * 1024 {
            return Err(BrowserError::bad("value is longer than 64 KiB"));
        }
        let _lock = self.action_lock.lock().await;
        let result = self.world_call(&format!("__spidertronAgent.fill({target}, {})", json!(value)), Duration::from_secs(10)).await?;
        self.settle(Duration::from_millis(200), Duration::from_secs(2)).await;
        Ok(self.action_result(ctx, json!({"ok": true, "element": result["element"]})))
    }

    async fn key_event(&self, params: Value) -> Result<bool, BrowserError> {
        let client = self.client.clone();
        let session = self.cdp_session.clone();
        let done = self.guarded(async move {
            client.call(Some(&session), "Input.dispatchKeyEvent", params).await.map(|_| ())
        }, Duration::from_secs(10)).await?;
        Ok(done.is_none())
    }

    pub async fn type_text(&self, ctx: &ActionCtx, reference: Option<&str>, selector: Option<&str>, text: &str) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        if text.chars().count() > 4096 {
            return Err(BrowserError::bad("text is longer than 4096 characters"));
        }
        let target = if reference.is_some() || selector.is_some() { Some(Self::target_json(reference, selector)?) } else { None };
        let _lock = self.action_lock.lock().await;
        if let Some(target) = &target {
            self.world_call(&format!("__spidertronAgent.focus({target})"), Duration::from_secs(10)).await?;
        }
        let mut typed = 0usize;
        for c in text.chars() {
            let (key, code, key_code, txt) = match c {
                '\n' | '\r' => ("Enter".to_string(), "Enter".to_string(), 13, "\r".to_string()),
                '\t' => ("Tab".to_string(), "Tab".to_string(), 9, String::new()),
                c => (c.to_string(), String::new(), 0, c.to_string()),
            };
            let mut down = json!({"type": if txt.is_empty() { "rawKeyDown" } else { "keyDown" }, "key": key, "code": code, "windowsVirtualKeyCode": key_code});
            if !txt.is_empty() {
                down["text"] = json!(txt);
                down["unmodifiedText"] = json!(txt);
            }
            if self.key_event(down).await? { break; }
            if self.key_event(json!({"type": "keyUp", "key": key, "code": code, "windowsVirtualKeyCode": key_code})).await? { break; }
            typed += 1;
        }
        self.settle(Duration::from_millis(300), Duration::from_secs(3)).await;
        self.refresh_location().await;
        Ok(self.action_result(ctx, json!({"ok": true, "typed_chars": typed})))
    }

    pub async fn press(&self, ctx: &ActionCtx, key: &str, reference: Option<&str>, selector: Option<&str>) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        let press = parse_key_combo(key).map_err(BrowserError::bad)?;
        let target = if reference.is_some() || selector.is_some() { Some(Self::target_json(reference, selector)?) } else { None };
        let _lock = self.action_lock.lock().await;
        if let Some(target) = &target {
            self.world_call(&format!("__spidertronAgent.focus({target})"), Duration::from_secs(10)).await?;
        }
        let mut down = json!({"type": if press.text.is_some() { "keyDown" } else { "rawKeyDown" }, "key": press.key, "code": press.code,
            "windowsVirtualKeyCode": press.key_code, "modifiers": press.modifiers});
        if let Some(text) = &press.text {
            down["text"] = json!(text);
            down["unmodifiedText"] = json!(text);
        }
        if !self.key_event(down).await? {
            self.key_event(json!({"type": "keyUp", "key": press.key, "code": press.code,
                "windowsVirtualKeyCode": press.key_code, "modifiers": press.modifiers})).await?;
        }
        self.settle(Duration::from_millis(300), Duration::from_secs(3)).await;
        self.refresh_location().await;
        Ok(self.action_result(ctx, json!({"ok": true, "key": press.key, "modifiers": press.modifiers})))
    }

    pub async fn select(&self, ctx: &ActionCtx, reference: Option<&str>, selector: Option<&str>, values: &[String]) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        let target = Self::target_json(reference, selector)?;
        if values.is_empty() || values.len() > 256 {
            return Err(BrowserError::bad("give 1 to 256 option values or labels"));
        }
        let _lock = self.action_lock.lock().await;
        let result = self.world_call(&format!("__spidertronAgent.select({target}, {})", json!(values)), Duration::from_secs(10)).await?;
        self.settle(Duration::from_millis(200), Duration::from_secs(2)).await;
        Ok(self.action_result(ctx, json!({"ok": true, "element": result["element"], "selected": result["selected"]})))
    }

    pub async fn wait(&self, ctx: &ActionCtx, selector: Option<&str>, state: Option<&str>, network_idle: bool, timeout_ms: Option<u64>) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        let timeout = Duration::from_millis(timeout_ms.unwrap_or(10_000).clamp(1, 60_000));
        let state = match state.unwrap_or("visible") {
            s @ ("visible" | "hidden" | "attached" | "detached") => s,
            other => return Err(BrowserError::bad(format!("unknown wait state `{other}`"))),
        };
        let _lock = self.action_lock.lock().await;
        let deadline = Instant::now() + timeout;
        let mut satisfied = selector.is_none();
        if let Some(selector) = selector {
            if selector.len() > 4096 {
                return Err(BrowserError::bad("selector is too long"));
            }
            loop {
                if self.st().pending_dialog.is_some() { break; }
                if let Ok(found) = self.world_call(&format!("__spidertronAgent.query({}, {})", json!(selector), json!(state)), Duration::from_secs(5)).await {
                    if found == true { satisfied = true; break; }
                }
                if Instant::now() >= deadline { break; }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        if network_idle && satisfied {
            self.settle(Duration::from_millis(500), deadline.saturating_duration_since(Instant::now())).await;
            satisfied = self.in_flight.load(Ordering::SeqCst) == 0;
        } else if selector.is_none() && !network_idle {
            tokio::time::sleep(timeout).await;
        }
        self.refresh_location().await;
        Ok(self.action_result(ctx, json!({"ok": true, "satisfied": satisfied})))
    }

    pub async fn evaluate(&self, ctx: &ActionCtx, expression: &str, timeout_ms: Option<u64>) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        if !self.allow_script {
            return Err(BrowserError { status: 403, code: "script_not_allowed",
                message: "this session was created without allow_script; create one with allow_script to evaluate JavaScript".into() });
        }
        if expression.is_empty() || expression.len() > MAX_EVAL_SOURCE {
            return Err(BrowserError::bad(format!("expression must be 1 to {MAX_EVAL_SOURCE} bytes")));
        }
        self.ensure_no_dialog()?;
        let _lock = self.action_lock.lock().await;
        let timeout = Duration::from_millis(timeout_ms.unwrap_or(10_000).clamp(100, 30_000));
        let client = self.client.clone();
        let session = self.cdp_session.clone();
        let expression = expression.to_string();
        let evaluated = self.guarded(async move {
            client.call_timeout(Some(&session), "Runtime.evaluate", json!({
                "expression": expression, "returnByValue": true, "awaitPromise": true, "userGesture": true,
            }), timeout + Duration::from_secs(1)).await
        }, timeout).await?;
        self.settle(Duration::from_millis(200), Duration::from_secs(2)).await;
        let Some(result) = evaluated else {
            return Ok(self.action_result(ctx, json!({"ok": false, "completed": false,
                "error": "a JavaScript dialog opened before the expression finished"})));
        };
        if let Some(details) = result.get("exceptionDetails") {
            let text = details["exception"]["description"].as_str().or_else(|| details["text"].as_str()).unwrap_or("exception");
            return Ok(self.action_result(ctx, json!({"ok": false, "completed": true, "exception": truncate_chars(text, 4096)})));
        }
        let value = &result["result"];
        let serialized = value.get("value").map(|v| v.to_string()).unwrap_or_else(|| "null".into());
        let out = if serialized.len() > MAX_EVAL_RESULT {
            json!({"ok": true, "completed": true, "type": value["type"], "truncated": true,
                "value_json_prefix": serialized.chars().take(MAX_EVAL_RESULT).collect::<String>()})
        } else {
            json!({"ok": true, "completed": true, "type": value["type"], "value": value.get("value").cloned().unwrap_or(Value::Null),
                "description": value["description"]})
        };
        Ok(self.action_result(ctx, out))
    }

    pub async fn handle_dialog(&self, ctx: &ActionCtx, accept: bool, prompt_text: Option<&str>) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        let seq = self.st().pending_dialog.ok_or_else(|| BrowserError::conflict("no_dialog", "no JavaScript dialog is open"))?;
        let mut params = json!({"accept": accept});
        if let Some(text) = prompt_text {
            params["promptText"] = json!(text.chars().take(4096).collect::<String>());
        }
        self.cdp("Page.handleJavaScriptDialog", params).await?;
        {
            let mut st = self.st();
            if let Some(d) = st.dialogs.iter_mut().find(|d| d.seq == seq) {
                d.outcome = if accept { "accepted".into() } else { "dismissed".into() };
            }
            if st.pending_dialog == Some(seq) {
                st.pending_dialog = None;
            }
        }
        self.settle(Duration::from_millis(200), Duration::from_secs(2)).await;
        Ok(self.action_result(ctx, json!({"ok": true, "handled_seq": seq, "accepted": accept})))
    }

    pub async fn cookies(&self, ctx: &ActionCtx, op: &str, urls: &[String], cookie: Option<&Value>) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        let _lock = self.action_lock.lock().await;
        let out = match op {
            "get" => {
                let result = if urls.is_empty() {
                    self.client.call(None, "Storage.getCookies", json!({})).await.map_err(BrowserError::internal)?
                } else {
                    self.cdp("Network.getCookies", json!({"urls": urls})).await?
                };
                json!({"cookies": result["cookies"]})
            }
            "set" => {
                let c = cookie.ok_or_else(|| BrowserError::bad("give the cookie to set"))?;
                let name = c["name"].as_str().filter(|s| !s.is_empty()).ok_or_else(|| BrowserError::bad("cookie name is required"))?;
                let mut params = json!({"name": name, "value": c["value"].as_str().unwrap_or("")});
                for (from, to) in [("url", "url"), ("domain", "domain"), ("path", "path"), ("same_site", "sameSite")] {
                    if let Some(v) = c[from].as_str().filter(|s| !s.is_empty()) { params[to] = json!(v); }
                }
                if params.get("url").is_none() && params.get("domain").is_none() {
                    return Err(BrowserError::bad("a cookie needs a url or a domain"));
                }
                for (from, to) in [("secure", "secure"), ("http_only", "httpOnly")] {
                    if let Some(v) = c[from].as_bool() { params[to] = json!(v); }
                }
                if let Some(v) = c["expires"].as_f64() { params["expires"] = json!(v); }
                let result = self.cdp("Network.setCookie", params).await?;
                json!({"ok": result["success"].as_bool().unwrap_or(true)})
            }
            "delete" => {
                let c = cookie.ok_or_else(|| BrowserError::bad("give the cookie name and url or domain to delete"))?;
                let mut params = json!({"name": c["name"].as_str().unwrap_or("")});
                for key in ["url", "domain", "path"] {
                    if let Some(v) = c[key].as_str().filter(|s| !s.is_empty()) { params[key] = json!(v); }
                }
                self.cdp("Network.deleteCookies", params).await?;
                json!({"ok": true})
            }
            "clear" => {
                self.cdp("Network.clearBrowserCookies", json!({})).await?;
                json!({"ok": true})
            }
            other => return Err(BrowserError::bad(format!("unknown cookie operation `{other}` (get, set, delete, clear)"))),
        };
        Ok(self.action_result(ctx, out))
    }

    pub async fn storage(&self, ctx: &ActionCtx, kind: &str, op: &str, key: Option<&str>, value: Option<&str>) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        if !matches!(kind, "local" | "session") {
            return Err(BrowserError::bad("storage kind is local or session"));
        }
        if !matches!(op, "get" | "set" | "remove" | "clear") {
            return Err(BrowserError::bad("storage operation is get, set, remove or clear"));
        }
        if matches!(op, "set" | "remove") && key.is_none() {
            return Err(BrowserError::bad("give a key"));
        }
        if value.is_some_and(|v| v.len() > 1024 * 1024) {
            return Err(BrowserError::bad("value is larger than 1 MiB"));
        }
        let _lock = self.action_lock.lock().await;
        let result = self.world_call(&format!("__spidertronAgent.storage({}, {}, {}, {})",
            json!(kind), json!(op), json!(key), json!(value.unwrap_or(""))), Duration::from_secs(10)).await?;
        Ok(self.action_result(ctx, json!({"ok": true, "result": result})))
    }

    pub fn download_bytes(&self, guid: &str) -> Result<(DownloadEntry, String), BrowserError> {
        let entry = self.st().downloads.iter().find(|d| d.guid == guid).cloned()
            .ok_or_else(|| BrowserError { status: 404, code: "not_found", message: "no such download".into() })?;
        if !guid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(BrowserError::bad("bad download id"));
        }
        let path = self.profile_dir.join("downloads").join(guid);
        let meta = std::fs::metadata(&path).map_err(|_| BrowserError::conflict("download_unavailable", "the download has no file yet"))?;
        if meta.len() > MAX_DOWNLOAD_READ {
            return Err(BrowserError::bad(format!("the download is larger than {MAX_DOWNLOAD_READ} bytes; read it from its exchange instead")));
        }
        let bytes = std::fs::read(&path).map_err(|e| BrowserError::internal(e.to_string()))?;
        Ok((entry, STANDARD.encode(bytes)))
    }

    // --- WebAuthn virtual authenticators (C2) ---

    pub async fn add_authenticator(&self, ctx: &ActionCtx, options: &Value) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        let protocol = options["protocol"].as_str().unwrap_or("ctap2");
        if !matches!(protocol, "ctap2" | "u2f") {
            return Err(BrowserError::bad("protocol is ctap2 or u2f"));
        }
        let transport = options["transport"].as_str().unwrap_or("internal");
        if !matches!(transport, "internal" | "usb" | "nfc" | "ble" | "hybrid") {
            return Err(BrowserError::bad("transport is internal, usb, nfc, ble or hybrid"));
        }
        let resident = options["has_resident_key"].as_bool().unwrap_or(true);
        let uv = options["has_user_verification"].as_bool().unwrap_or(true);
        let verified = options["is_user_verified"].as_bool().unwrap_or(true);
        let _lock = self.action_lock.lock().await;
        if self.st().authenticators.len() >= 4 {
            return Err(BrowserError::conflict("too_many_authenticators", "a session holds at most 4 virtual authenticators"));
        }
        if !self.st().webauthn_enabled {
            self.cdp("WebAuthn.enable", json!({"enableUI": false})).await?;
            self.st().webauthn_enabled = true;
        }
        let mut auth_options = json!({"protocol": protocol, "transport": transport, "hasResidentKey": resident,
            "hasUserVerification": uv, "isUserVerified": verified, "automaticPresenceSimulation": true});
        if protocol == "ctap2" {
            auth_options["ctap2Version"] = json!("ctap2_1");
        }
        let created = self.cdp("WebAuthn.addVirtualAuthenticator", json!({"options": auth_options})).await?;
        let id = created["authenticatorId"].as_str().ok_or_else(|| BrowserError::internal("Chrome returned no authenticator ID"))?.to_string();
        let info = AuthenticatorInfo { authenticator_id: id, protocol: protocol.into(), transport: transport.into(),
            has_resident_key: resident, has_user_verification: uv, is_user_verified: verified };
        self.st().authenticators.push(info.clone());
        Ok(self.action_result(ctx, json!({"ok": true, "authenticator": info})))
    }

    fn known_authenticator(&self, id: &str) -> Result<(), BrowserError> {
        if self.st().authenticators.iter().any(|a| a.authenticator_id == id) {
            Ok(())
        } else {
            Err(BrowserError { status: 404, code: "not_found", message: "no such virtual authenticator in this session".into() })
        }
    }

    /// Credentials on an authenticator. Private keys are never returned.
    pub async fn credentials(&self, authenticator_id: &str) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        self.known_authenticator(authenticator_id)?;
        let result = self.cdp("WebAuthn.getCredentials", json!({"authenticatorId": authenticator_id})).await?;
        let creds: Vec<Value> = result["credentials"].as_array().into_iter().flatten().map(|c| json!({
            "credential_id": c["credentialId"].as_str().map(|id| spidertron_core::webauthn::decode_b64_any(id).map(|b| spidertron_core::webauthn::b64url(&b)).unwrap_or_else(|_| id.to_string())),
            "rp_id": c["rpId"],
            "is_resident_credential": c["isResidentCredential"],
            "user_handle": c["userHandle"].as_str().map(|h| spidertron_core::webauthn::decode_b64_any(h).map(|b| spidertron_core::webauthn::b64url(&b)).unwrap_or_else(|_| h.to_string())),
            "sign_count": c["signCount"],
        })).collect();
        Ok(json!({"authenticator_id": authenticator_id, "credentials": creds}))
    }

    pub async fn authenticator_op(&self, ctx: &ActionCtx, authenticator_id: &str, op: &str, body: &Value) -> Result<Value, BrowserError> {
        self.ensure_live()?;
        self.known_authenticator(authenticator_id)?;
        let _lock = self.action_lock.lock().await;
        let out = match op {
            "remove_credential" => {
                let id = body["credential_id"].as_str().ok_or_else(|| BrowserError::bad("credential_id is required"))?;
                let raw = spidertron_core::webauthn::decode_b64_any(id).map_err(|_| BrowserError::bad("credential_id is not base64url"))?;
                self.cdp("WebAuthn.removeCredential", json!({"authenticatorId": authenticator_id, "credentialId": STANDARD.encode(raw)})).await?;
                json!({"ok": true})
            }
            "clear_credentials" => {
                self.cdp("WebAuthn.clearCredentials", json!({"authenticatorId": authenticator_id})).await?;
                json!({"ok": true})
            }
            "set_user_verified" => {
                let verified = body["is_user_verified"].as_bool().ok_or_else(|| BrowserError::bad("is_user_verified is required"))?;
                self.cdp("WebAuthn.setUserVerified", json!({"authenticatorId": authenticator_id, "isUserVerified": verified})).await?;
                if let Some(a) = self.st().authenticators.iter_mut().find(|a| a.authenticator_id == authenticator_id) {
                    a.is_user_verified = verified;
                }
                json!({"ok": true, "is_user_verified": verified})
            }
            "import_credential" => {
                // Only a credential whose private key the caller holds and passes explicitly.
                let key_text = body["private_key_pkcs8"].as_str().ok_or_else(|| BrowserError::bad("private_key_pkcs8 is required to import a credential"))?;
                let key = spidertron_core::webauthn::P256Key::from_any(key_text.as_bytes()).map_err(BrowserError::bad)?;
                let rp_id = body["rp_id"].as_str().filter(|s| !s.is_empty()).ok_or_else(|| BrowserError::bad("rp_id is required"))?;
                let id = body["credential_id"].as_str().ok_or_else(|| BrowserError::bad("credential_id is required"))?;
                let raw_id = spidertron_core::webauthn::decode_b64_any(id).map_err(|_| BrowserError::bad("credential_id is not base64url"))?;
                let mut credential = json!({"credentialId": STANDARD.encode(&raw_id), "isResidentCredential": body["is_resident"].as_bool().unwrap_or(false),
                    "rpId": rp_id, "privateKey": STANDARD.encode(key.pkcs8()), "signCount": body["sign_count"].as_u64().unwrap_or(0)});
                if let Some(handle) = body["user_handle"].as_str() {
                    let raw = spidertron_core::webauthn::decode_b64_any(handle).map_err(|_| BrowserError::bad("user_handle is not base64url"))?;
                    credential["userHandle"] = json!(STANDARD.encode(raw));
                }
                self.cdp("WebAuthn.addCredential", json!({"authenticatorId": authenticator_id, "credential": credential})).await?;
                json!({"ok": true, "credential_id": spidertron_core::webauthn::b64url(&raw_id)})
            }
            "remove_authenticator" => {
                self.cdp("WebAuthn.removeVirtualAuthenticator", json!({"authenticatorId": authenticator_id})).await?;
                self.st().authenticators.retain(|a| a.authenticator_id != authenticator_id);
                json!({"ok": true})
            }
            other => return Err(BrowserError::bad(format!("unknown authenticator operation `{other}`"))),
        };
        Ok(self.action_result(ctx, out))
    }

    // --- request pump ---

    fn record_network(&self, entry_fn: impl FnOnce(u64) -> NetworkEntry) {
        let mut st = self.st();
        st.network_seq += 1;
        let entry = entry_fn(st.network_seq);
        match entry.status {
            "sent" => st.counters.sent += 1,
            "blocked" => {
                st.counters.blocked += 1;
                let reason = entry.reason.clone().unwrap_or_default();
                let key = reason.split(':').next().unwrap_or_default().to_string();
                *st.blocked_by_reason.entry(key).or_default() += 1;
            }
            _ => st.counters.failed += 1,
        }
        st.last_network_activity = Instant::now();
        bounded_push(&mut st.network, entry, MAX_NETWORK_ENTRIES);
    }

    async fn handle_paused(self: Arc<Self>, params: Value) {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        self.st().last_network_activity = Instant::now();
        let started = Instant::now();
        let started_ms = now_ms();
        let request_id = params["requestId"].as_str().unwrap_or_default().to_string();
        let request = &params["request"];
        let url = request["url"].as_str().unwrap_or_default().to_string();
        let method = request["method"].as_str().unwrap_or("GET").to_ascii_uppercase();
        let resource_type = params["resourceType"].as_str().unwrap_or("Other").to_string();
        let action = self.st().current_action.clone();
        let outcome = self.dispatch(&request_id, request, &url, &method, &action).await;
        let (status, reason, exchange_id, status_code) = match outcome {
            Dispatched::Sent { exchange_id, status_code } => ("sent", None, Some(exchange_id), status_code),
            Dispatched::Blocked(reason) => {
                let _ = self.client.call(Some(&self.cdp_session), "Fetch.failRequest", json!({"requestId": request_id, "errorReason": "BlockedByClient"})).await;
                ("blocked", Some(reason), None, None)
            }
            Dispatched::Failed { reason, exchange_id } => {
                let _ = self.client.call(Some(&self.cdp_session), "Fetch.failRequest", json!({"requestId": request_id, "errorReason": "Failed"})).await;
                ("failed", Some(reason), exchange_id, None)
            }
        };
        self.record_network(|seq| NetworkEntry {
            seq, action_id: action.action_id.clone(), method, url: truncate_chars(&url, 2048), resource_type,
            status, reason, exchange_id, status_code, started_at_ms: started_ms,
            duration_ms: started.elapsed().as_millis() as i64,
        });
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
    }

    async fn dispatch(&self, request_id: &str, request: &Value, url: &str, method: &str, action: &ActionCtx) -> Dispatched {
        if self.is_closed() {
            return Dispatched::Blocked("session_closed".into());
        }
        let target = match scope_verdict(self.store.as_ref(), &self.project_id, url) {
            Ok(target) => target,
            Err(reason) => return Dispatched::Blocked(reason),
        };
        // Body: exact bytes from postDataEntries when Chrome supplies them.
        let mut body = Vec::new();
        if let Some(entries) = request["postDataEntries"].as_array() {
            for entry in entries {
                if let Some(b) = entry["bytes"].as_str() {
                    match STANDARD.decode(b) {
                        Ok(bytes) => body.extend_from_slice(&bytes),
                        Err(_) => return Dispatched::Blocked("body_unreadable".into()),
                    }
                }
                if body.len() > MAX_REQUEST_BODY {
                    return Dispatched::Blocked("body_too_large".into());
                }
            }
        } else if let Some(text) = request["postData"].as_str() {
            body = text.as_bytes().to_vec();
        } else if request["hasPostData"].as_bool().unwrap_or(false) {
            return Dispatched::Blocked("body_unavailable".into());
        }
        if body.len() > MAX_REQUEST_BODY {
            return Dispatched::Blocked("body_too_large".into());
        }
        let mut raw = format!("{method} {} HTTP/1.1\r\nHost: {}\r\n", raw_request_target(url), target.host_header()).into_bytes();
        if let Some(headers) = request["headers"].as_object() {
            for (name, value) in headers {
                let Some(value) = value.as_str() else { continue; };
                if matches!(name.to_ascii_lowercase().as_str(), "host" | "content-length" | "connection" | "proxy-connection") {
                    continue;
                }
                if name.is_empty() || name.bytes().any(|b| b <= 32 || b >= 127 || b == b':') || value.bytes().any(|b| b == b'\r' || b == b'\n') {
                    return Dispatched::Blocked("invalid_header".into());
                }
                raw.extend_from_slice(name.as_bytes());
                raw.extend_from_slice(b": ");
                raw.extend_from_slice(value.as_bytes());
                raw.extend_from_slice(b"\r\n");
            }
        }
        if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
            raw.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        raw.extend_from_slice(b"Connection: close\r\n\r\n");
        raw.extend_from_slice(&body);

        // Reserve budget only for requests that passed scope, so refusals never spend it.
        let reserved = self.requests_reserved.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |used| (used < self.max_requests).then_some(used + 1));
        if reserved.is_err() {
            return Dispatched::Blocked(format!("budget_exhausted: the session's {} request budget is spent", self.max_requests));
        }
        let lease = match global_pool_manager().acquire_lease(self.store.as_ref(), &self.project_id, self.pool_id.as_deref(),
            &target.scheme, &target.host, target.port, &target.path, true).await {
            Ok(lease) => lease,
            Err(reason) => {
                self.requests_reserved.fetch_sub(1, Ordering::SeqCst);
                return Dispatched::Blocked(format!("pool: {reason}"));
            }
        };
        if let Some(gate) = &self.rate_gate {
            gate.wait().await;
        }
        // Scope can change while a request waits for a pool slot or the rate gate.
        if self.is_closed() {
            self.requests_reserved.fetch_sub(1, Ordering::SeqCst);
            return Dispatched::Blocked("session_closed".into());
        }
        if let Err(reason) = scope_verdict(self.store.as_ref(), &self.project_id, url) {
            self.requests_reserved.fetch_sub(1, Ordering::SeqCst);
            return Dispatched::Blocked(reason);
        }
        let outcome = send_raw_request_direct(Arc::clone(&self.store), self.events.clone(), ReplayRequestParams {
            project_id: self.project_id.clone(),
            target_host: target.host.clone(),
            target_port: target.port,
            use_tls: target.use_tls(),
            raw_request: raw,
            auto_content_length: false,
            source: TrafficSource::Browser,
            attribution: action.attribution.clone(),
            parent_exchange_id: None,
            run_passive: true,
            connect_ip: None,
            sni_override: None,
            protocol: Default::default(),
            raw_h2_headers: None,
            session_id: None,
            protected_fields: Vec::new(),
        }, WireReadLimits::default(), vec![format!("browser.session:{}", self.id), format!("browser.action:{}", action.action_id)]).await;
        if let Some(lease) = &lease {
            let timed_out = outcome.exchange.failure_stage.contains("timeout") || outcome.error_text.to_ascii_lowercase().contains("timeout");
            if let PoolOutcomeAction::PauseJob(_) = global_pool_manager().record_outcome(self.store.as_ref(), &self.project_id, &lease.pool_id, outcome.exchange.status_code, timed_out) {
                // The pool pauses itself; later acquisitions are refused and listed as blocked.
            }
        }
        let exchange_id = outcome.exchange.id.clone();
        if outcome.exchange.failure_stage == crate::agent_scope::AGENT_SCOPE_STAGE {
            return Dispatched::Blocked(format!("agent_scope: {}", outcome.error_text));
        }
        if outcome.raw_response.is_empty() {
            return Dispatched::Failed { reason: if outcome.error_text.is_empty() { "no response".into() } else { truncate_chars(&outcome.error_text, 300) }, exchange_id: Some(exchange_id) };
        }
        match fulfill_raw_response(&self.client, &self.cdp_session, request_id, &outcome.raw_response, method == "HEAD").await {
            Ok(()) => Dispatched::Sent { exchange_id, status_code: outcome.exchange.status_code },
            Err(error) => Dispatched::Failed { reason: truncate_chars(&error, 300), exchange_id: Some(exchange_id) },
        }
    }

    fn on_event(self: &Arc<Self>, value: Value, permits: &Arc<Semaphore>) {
        let method = value["method"].as_str().unwrap_or_default();
        let session = value["sessionId"].as_str();
        let ours = session == Some(self.cdp_session.as_str());
        let params = &value["params"];
        match method {
            "Fetch.requestPaused" if ours => {
                let permits = Arc::clone(permits);
                let this = Arc::clone(self);
                let params = params.clone();
                tokio::spawn(async move {
                    let Ok(_permit) = permits.acquire_owned().await else { return; };
                    this.handle_paused(params).await;
                });
            }
            "Runtime.consoleAPICalled" if ours => {
                let text: Vec<String> = params["args"].as_array().into_iter().flatten().map(|arg| {
                    match arg.get("value") {
                        Some(Value::String(s)) => s.clone(),
                        Some(v) if !v.is_null() => v.to_string(),
                        _ => arg["description"].as_str().or_else(|| arg["unserializableValue"].as_str()).unwrap_or(arg["type"].as_str().unwrap_or("")).to_string(),
                    }
                }).collect();
                let url = params["stackTrace"]["callFrames"][0]["url"].as_str().filter(|u| !u.is_empty()).map(|u| truncate_chars(u, 500));
                self.push_console(params["type"].as_str().unwrap_or("log"), &text.join(" "), url);
            }
            "Runtime.exceptionThrown" if ours => {
                let details = &params["exceptionDetails"];
                let text = details["exception"]["description"].as_str().or_else(|| details["text"].as_str()).unwrap_or("exception");
                let url = details["url"].as_str().filter(|u| !u.is_empty()).map(|u| truncate_chars(u, 500));
                self.push_console("exception", text, url);
            }
            "Page.javascriptDialogOpening" if ours => {
                let mut st = self.st();
                st.dialog_seq += 1;
                let seq = st.dialog_seq;
                let entry = DialogEntry {
                    seq,
                    kind: params["type"].as_str().unwrap_or("alert").to_string(),
                    message: truncate_chars(params["message"].as_str().unwrap_or(""), 4096),
                    default_prompt: truncate_chars(params["defaultPrompt"].as_str().unwrap_or(""), 4096),
                    url: truncate_chars(params["url"].as_str().unwrap_or(""), 2048),
                    opened_at_ms: now_ms(),
                    outcome: "open".into(),
                };
                bounded_push(&mut st.dialogs, entry, MAX_DIALOG_ENTRIES);
                st.pending_dialog = Some(seq);
                drop(st);
                self.dialog_tx.send_modify(|n| *n += 1);
            }
            "Page.javascriptDialogClosed" if ours => {
                let mut st = self.st();
                if let Some(seq) = st.pending_dialog.take() {
                    let accepted = params["result"].as_bool().unwrap_or(false);
                    if let Some(d) = st.dialogs.iter_mut().find(|d| d.seq == seq && d.outcome == "open") {
                        d.outcome = if accepted { "accepted".into() } else { "dismissed".into() };
                    }
                }
            }
            "Runtime.executionContextCreated" if ours => {
                let ctx = &params["context"];
                if ctx["name"] == WORLD_NAME && ctx["auxData"]["frameId"] == self.target_id.as_str() {
                    if let Some(id) = ctx["id"].as_i64() {
                        self.st().world_ctx = Some(id);
                    }
                }
            }
            "Runtime.executionContextsCleared" if ours => {
                self.st().world_ctx = None;
            }
            "Runtime.executionContextDestroyed" if ours => {
                let mut st = self.st();
                if st.world_ctx.is_some() && st.world_ctx == params["executionContextId"].as_i64() {
                    st.world_ctx = None;
                }
            }
            "Page.frameNavigated" if ours => {
                let frame = &params["frame"];
                if frame.get("parentId").is_none() {
                    let mut st = self.st();
                    st.url = frame["url"].as_str().unwrap_or_default().to_string();
                }
            }
            "Browser.downloadWillBegin" => {
                let url = params["url"].as_str().unwrap_or_default().to_string();
                let mut st = self.st();
                if st.downloads.len() >= MAX_DOWNLOADS {
                    st.downloads.remove(0);
                }
                let exchange_id = st.network.iter().rev().find(|n| n.url == url).and_then(|n| n.exchange_id.clone());
                st.downloads.push(DownloadEntry {
                    guid: params["guid"].as_str().unwrap_or_default().to_string(),
                    url: truncate_chars(&url, 2048),
                    suggested_filename: truncate_chars(params["suggestedFilename"].as_str().unwrap_or(""), 255),
                    state: "inProgress".into(), received_bytes: 0, total_bytes: 0, exchange_id,
                });
            }
            "Browser.downloadProgress" => {
                let guid = params["guid"].as_str().unwrap_or_default();
                let mut st = self.st();
                if let Some(d) = st.downloads.iter_mut().find(|d| d.guid == guid) {
                    d.state = params["state"].as_str().unwrap_or("inProgress").to_string();
                    d.received_bytes = params["receivedBytes"].as_f64().unwrap_or(0.0) as u64;
                    d.total_bytes = params["totalBytes"].as_f64().unwrap_or(0.0) as u64;
                }
            }
            "Inspector.targetCrashed" | "Target.targetCrashed" => {
                self.st().crashed = Some("the page renderer crashed".into());
            }
            "Inspector.detached" if ours => {
                self.st().crashed.get_or_insert_with(|| "Chrome detached the page".into());
            }
            _ => {}
        }
    }

    fn push_console(&self, level: &str, text: &str, url: Option<String>) {
        let mut st = self.st();
        st.console_seq += 1;
        let entry = ConsoleEntry { seq: st.console_seq, level: level.to_string(), text: truncate_chars(text, 4096), url, at_ms: now_ms() };
        bounded_push(&mut st.console, entry, MAX_CONSOLE_ENTRIES);
    }

    /// End Chrome and remove its profile. Safe to call more than once.
    pub async fn shutdown(&self, reason: &str) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        *self.close_reason.lock().unwrap() = Some(reason.to_string());
        let handles = self.process.lock().unwrap().take();
        if let Some(mut handles) = handles {
            if let Some(pump) = handles.pump.take() {
                pump.abort();
            }
            kill_process_group(self.chrome_pid);
            let _ = handles.child.kill().await;
            let _ = handles.child.wait().await;
            handles.gate.abort();
            handles.writer.abort();
            handles.reader.abort();
        }
        remove_profile(&self.profile_dir).await;
    }

    /// Synchronous best-effort shutdown for node exit.
    fn shutdown_blocking(&self, reason: &str) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        *self.close_reason.lock().unwrap() = Some(reason.to_string());
        if let Some(mut handles) = self.process.lock().unwrap().take() {
            if let Some(pump) = handles.pump.take() {
                pump.abort();
            }
            kill_process_group(self.chrome_pid);
            let _ = handles.child.start_kill();
            for _ in 0..40 {
                if matches!(handles.child.try_wait(), Ok(Some(_))) { break; }
                std::thread::sleep(Duration::from_millis(50));
            }
            handles.gate.abort();
            handles.writer.abort();
            handles.reader.abort();
        }
        if let Some(socket_dir) = chrome_socket_dir(&self.profile_dir) {
            let _ = std::fs::remove_dir_all(socket_dir);
        }
        for _ in 0..10 {
            if std::fs::remove_dir_all(&self.profile_dir).is_ok() || !self.profile_dir.exists() { break; }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

enum Dispatched {
    Sent { exchange_id: String, status_code: Option<u16> },
    Blocked(String),
    Failed { reason: String, exchange_id: Option<String> },
}

/// Kill Chrome's whole process group (renderers, GPU and utility helpers included).
///
/// This calls kill(2) directly. Never run the `kill` command with a negative PID argument:
/// procps-ng 4.0.4 (Ubuntu 24.04) reads only the first digit of `-12345`, so
/// `kill -KILL -12345` became `kill(-1, SIGKILL)` and killed every process of the user,
/// including the GitHub Actions runner.
fn kill_process_group(pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(pgid) = pid.and_then(|p| libc::pid_t::try_from(p).ok()).filter(|p| *p > 1) {
        // SAFETY: kill(2) takes no pointers. A negative argument names exactly one process
        // group, and `pgid > 1` excludes 0 (our own group) and 1 (every process we may signal).
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    let _ = pid;
}

/// Kill one process by PID with kill(2).
#[cfg(target_os = "linux")]
fn kill_process(pid: u32) {
    if let Some(pid) = libc::pid_t::try_from(pid).ok().filter(|p| *p > 1) {
        // SAFETY: kill(2) takes no pointers; a positive argument names exactly one process.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
}

/// Chrome keeps its singleton socket in a separate temporary directory, named by a symlink
/// in the profile, and removes it only on a clean exit. Find it so a killed Chrome's socket
/// directory can be removed with the profile. Only a `com.google.Chrome.*` or
/// `org.chromium.Chromium.*` directory directly under the temporary directory qualifies.
fn chrome_socket_dir(profile: &Path) -> Option<PathBuf> {
    let link = std::fs::read_link(profile.join("SingletonSocket")).ok()?;
    let dir = link.parent()?.to_path_buf();
    let name = dir.file_name()?.to_string_lossy().to_string();
    let temp = std::env::temp_dir();
    let same_parent = dir.parent().is_some_and(|p| p == temp || std::fs::canonicalize(p).ok() == std::fs::canonicalize(&temp).ok());
    (same_parent && (name.starts_with("com.google.Chrome.") || name.starts_with("org.chromium.Chromium."))).then_some(dir)
}

async fn remove_profile(dir: &Path) {
    if let Some(socket_dir) = chrome_socket_dir(dir) {
        let _ = tokio::fs::remove_dir_all(socket_dir).await;
    }
    for _ in 0..20 {
        if tokio::fs::remove_dir_all(dir).await.is_ok() || !dir.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(target_os = "linux")]
fn process_alive(pid: u32) -> bool {
    // A zombie has exited even though its /proc entry remains.
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat.rsplit(')').next().and_then(|rest| rest.split_whitespace().next()) != Some("Z"),
        Err(_) => false,
    }
}

#[cfg(target_os = "linux")]
fn process_cmdline_contains(pid: u32, needle: &str) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline")).map(|raw| String::from_utf8_lossy(&raw).contains(needle)).unwrap_or(false)
}

/// Remove the profiles of sessions whose node exited without closing them, and stop their
/// Chrome. A profile is touched only when the node that wrote its pid file is gone and the
/// Chrome process still running from it names that profile on its command line. Returns the
/// number of profiles removed. Only Linux can check this; elsewhere nothing is removed.
pub fn cleanup_stale_session_profiles() -> usize {
    #[cfg(target_os = "linux")]
    {
        let mut removed = 0;
        let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else { return 0; };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with(PROFILE_PREFIX) {
                continue;
            }
            let dir = entry.path();
            let Ok(text) = std::fs::read_to_string(dir.join(PID_FILE)) else { continue; };
            let Ok(info) = serde_json::from_str::<Value>(&text) else { continue; };
            let owner = info["owner_pid"].as_u64().unwrap_or(0) as u32;
            if owner == 0 || process_alive(owner) {
                continue;
            }
            if let Some(chrome) = info["chrome_pid"].as_u64().map(|p| p as u32) {
                if process_alive(chrome) && process_cmdline_contains(chrome, &dir.display().to_string()) {
                    kill_process_group(Some(chrome));
                    kill_process(chrome);
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
            if let Some(socket_dir) = chrome_socket_dir(&dir) {
                let _ = std::fs::remove_dir_all(socket_dir);
            }
            if std::fs::remove_dir_all(&dir).is_ok() {
                removed += 1;
            }
        }
        removed
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// All interactive browser sessions on a node.
pub struct BrowserSessionManager {
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    sessions: Mutex<HashMap<String, Arc<InteractiveSession>>>,
    closed: Mutex<VecDeque<Value>>,
    launching: AtomicUsize,
    max_sessions: usize,
}

impl BrowserSessionManager {
    pub fn new(store: Arc<dyn ProjectStore>, events: broadcast::Sender<NodeEvent>) -> Arc<Self> {
        Arc::new(Self {
            store, events,
            sessions: Mutex::new(HashMap::new()),
            closed: Mutex::new(VecDeque::new()),
            launching: AtomicUsize::new(0),
            max_sessions: MAX_BROWSER_SESSIONS,
        })
    }

    /// Close sessions that have been idle past their timeout or whose browser stopped.
    pub fn spawn_reaper(self: &Arc<Self>) -> AbortHandle {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Some(manager) = weak.upgrade() else { break; };
                let expired: Vec<(Arc<InteractiveSession>, &'static str)> = manager.sessions.lock().unwrap().values()
                    .filter_map(|s| {
                        if s.st().crashed.is_some() {
                            Some((Arc::clone(s), "browser stopped"))
                        } else if s.idle_for() >= s.idle_timeout {
                            Some((Arc::clone(s), "idle timeout"))
                        } else {
                            None
                        }
                    }).collect();
                for (session, reason) in expired {
                    manager.close(&session.project_id, &session.id, reason).await;
                }
            }
        }).abort_handle()
    }

    pub fn get(&self, project_id: &str, session_id: &str) -> Option<Arc<InteractiveSession>> {
        self.sessions.lock().unwrap().get(session_id).filter(|s| s.project_id == project_id).cloned()
    }

    /// A closed session's final summary, kept briefly so callers can see why it ended.
    pub fn closed_summary(&self, project_id: &str, session_id: &str) -> Option<Value> {
        self.closed.lock().unwrap().iter().find(|s| s["id"] == session_id && s["project_id"] == project_id).cloned()
    }

    pub fn list(&self, project_id: &str) -> Vec<Value> {
        let mut live: Vec<Arc<InteractiveSession>> = self.sessions.lock().unwrap().values().filter(|s| s.project_id == project_id).cloned().collect();
        live.sort_by_key(|s| s.created_at_ms);
        let mut out: Vec<Value> = live.iter().map(|s| s.summary()).collect();
        out.extend(self.closed.lock().unwrap().iter().filter(|s| s["project_id"] == project_id).cloned());
        out
    }

    pub fn live_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    pub async fn close(&self, project_id: &str, session_id: &str, reason: &str) -> Option<Value> {
        // Stop Chrome while the session is still listed (callers see it as closing, 410), then
        // move it to the closed list in one step so a reader never finds it in neither list.
        let session = self.get(project_id, session_id)?;
        session.shutdown(reason).await;
        let summary = session.summary();
        let mut closed = self.closed.lock().unwrap();
        let removed = self.sessions.lock().unwrap().remove(session_id);
        if removed.is_none() {
            // A concurrent close already recorded it.
            return Some(summary);
        }
        if closed.len() >= MAX_CLOSED_SUMMARIES {
            closed.pop_front();
        }
        closed.push_back(summary.clone());
        Some(summary)
    }

    /// Stop every session's Chrome and remove its profile; for node shutdown.
    pub fn shutdown_all(&self) {
        let sessions: Vec<Arc<InteractiveSession>> = self.sessions.lock().unwrap().drain().map(|(_, s)| s).collect();
        for session in sessions {
            session.shutdown_blocking("node shutdown");
        }
    }

    pub async fn create(&self, project_id: &str, owner: SessionOwner, ctx: &ActionCtx, options: BrowserCreateOptions) -> Result<Arc<InteractiveSession>, BrowserError> {
        let width = options.viewport_width.unwrap_or(1280);
        let height = options.viewport_height.unwrap_or(800);
        if !(200..=3840).contains(&width) || !(200..=2160).contains(&height) {
            return Err(BrowserError::bad("viewport must be 200-3840 wide and 200-2160 high"));
        }
        let idle_secs = options.idle_timeout_secs.unwrap_or(DEFAULT_IDLE_TIMEOUT_SECS);
        if !(5..=4 * 3600).contains(&idle_secs) {
            return Err(BrowserError::bad("idle_timeout_secs must be between 5 and 14400"));
        }
        let max_requests = options.max_requests.unwrap_or(DEFAULT_MAX_REQUESTS);
        if !(1..=MAX_MAX_REQUESTS).contains(&max_requests) {
            return Err(BrowserError::bad(format!("max_requests must be between 1 and {MAX_MAX_REQUESTS}")));
        }
        if let Some(rate) = options.requests_per_second {
            if !(0.1..=100.0).contains(&rate) || !rate.is_finite() {
                return Err(BrowserError::bad("requests_per_second must be between 0.1 and 100"));
            }
        }
        let name = options.name.clone().map(|n| truncate_chars(n.trim(), 80)).filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("browser-{}", &new_id()[..8]));
        let identity_cookies = match options.identity_session_id.as_deref().filter(|s| !s.is_empty()) {
            None => Vec::new(),
            Some(id) => {
                let workspace = crate::sessions::load_session_workspace(self.store.as_ref(), project_id);
                let profile = workspace.sessions.iter().find(|s| s.id == id)
                    .ok_or_else(|| BrowserError::bad(format!("no Session/Identity profile `{id}` in this project")))?;
                if !profile.enabled {
                    return Err(BrowserError::bad(format!("Session/Identity profile `{id}` is disabled")));
                }
                let now = now_ms();
                profile.cookie_jar.cookies.iter().filter(|c| c.expires_at_ms.is_none_or(|at| at > now)).cloned().collect()
            }
        };

        // Reserve a slot before the slow launch so concurrent creates cannot exceed the cap.
        let reserved = self.launching.fetch_add(1, Ordering::SeqCst);
        if reserved + self.live_count() >= self.max_sessions {
            self.launching.fetch_sub(1, Ordering::SeqCst);
            return Err(BrowserError { status: 429, code: "too_many_browser_sessions",
                message: format!("this node already runs {} browser sessions; close one first", self.max_sessions) });
        }
        let launched = launch_chrome(&ChromeLaunch {
            profile_prefix: PROFILE_PREFIX,
            window: Some((width, height)),
            own_process_group: true,
            event_capacity: 8192,
            forward_event: |method| matches!(method,
                "Fetch.requestPaused" | "Runtime.consoleAPICalled" | "Runtime.exceptionThrown"
                | "Page.javascriptDialogOpening" | "Page.javascriptDialogClosed" | "Runtime.executionContextCreated"
                | "Runtime.executionContextsCleared" | "Runtime.executionContextDestroyed" | "Page.frameNavigated"
                | "Browser.downloadWillBegin" | "Browser.downloadProgress" | "Inspector.targetCrashed"
                | "Target.targetCrashed" | "Inspector.detached"),
        }).await;
        let process = match launched {
            Ok(p) => p,
            Err(e) => {
                self.launching.fetch_sub(1, Ordering::SeqCst);
                return Err(BrowserError { status: 503, code: "browser_unavailable", message: e });
            }
        };
        let result = self.finish_create(project_id, owner, ctx, options, process, (width, height), idle_secs, max_requests, name, identity_cookies).await;
        self.launching.fetch_sub(1, Ordering::SeqCst);
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_create(
        &self, project_id: &str, owner: SessionOwner, ctx: &ActionCtx, options: BrowserCreateOptions, process: ChromeProcess,
        viewport: (u32, u32), idle_secs: u64, max_requests: u32, name: String, identity_cookies: Vec<spidertron_core::sessions::CookieEntry>,
    ) -> Result<Arc<InteractiveSession>, BrowserError> {
        let ChromeProcess { client, events, overflow, child, profile_dir, gate, writer, reader } = process;
        let chrome_pid = child.id();
        let _ = std::fs::write(profile_dir.join(PID_FILE), json!({"owner_pid": std::process::id(), "chrome_pid": chrome_pid}).to_string());
        let mut handles = ProcessHandles { child, gate, writer, reader, pump: None };
        let setup = async {
            let target = client.call(None, "Target.createTarget", json!({"url": "about:blank"})).await?;
            let target_id = target["targetId"].as_str().ok_or("Chrome did not return a target ID")?.to_string();
            let attached = client.call(None, "Target.attachToTarget", json!({"targetId": target_id, "flatten": true})).await?;
            let session = attached["sessionId"].as_str().ok_or("Chrome did not return a session ID")?.to_string();
            let s = Some(session.as_str());
            client.call(s, "Page.enable", json!({})).await?;
            client.call(s, "Runtime.enable", json!({})).await?;
            client.call(s, "Network.setBypassServiceWorker", json!({"bypass": true})).await?;
            client.call(s, "Network.setCacheDisabled", json!({"cacheDisabled": true})).await?;
            client.call(s, "Emulation.setDeviceMetricsOverride", json!({"width": viewport.0, "height": viewport.1, "deviceScaleFactor": 1, "mobile": false})).await?;
            let downloads = profile_dir.join("downloads");
            let _ = std::fs::create_dir_all(&downloads);
            client.call(None, "Browser.setDownloadBehavior", json!({"behavior": "allowAndName", "downloadPath": downloads.display().to_string(), "eventsEnabled": true})).await?;
            for c in &identity_cookies {
                let mut params = json!({"name": c.name, "value": c.value, "domain": c.domain, "path": c.path, "secure": c.secure, "httpOnly": c.http_only});
                if let Some(at) = c.expires_at_ms {
                    params["expires"] = json!(at as f64 / 1000.0);
                }
                client.call(s, "Network.setCookie", params).await?;
            }
            // Interception last: everything after this point goes through the pump.
            client.call(s, "Fetch.enable", json!({"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})).await?;
            Ok::<(String, String), String>((target_id, session))
        }.await;
        let (target_id, cdp_session) = match setup {
            Ok(ids) => ids,
            Err(error) => {
                kill_process_group(chrome_pid);
                let _ = handles.child.kill().await;
                let _ = handles.child.wait().await;
                handles.gate.abort();
                handles.writer.abort();
                handles.reader.abort();
                remove_profile(&profile_dir).await;
                return Err(BrowserError { status: 503, code: "browser_unavailable", message: error });
            }
        };
        let (dialog_tx, _) = watch::channel(0u64);
        let now = Instant::now();
        let session = Arc::new(InteractiveSession {
            id: new_id(),
            project_id: project_id.to_string(),
            name,
            owner,
            created_at_ms: now_ms(),
            idle_timeout: Duration::from_secs(idle_secs),
            max_requests,
            requests_per_second: options.requests_per_second,
            pool_id: options.pool_id.clone().filter(|p| !p.is_empty()),
            allow_script: options.allow_script,
            viewport,
            identity_session_id: options.identity_session_id.clone().filter(|s| !s.is_empty()),
            chrome_pid,
            profile_dir,
            client,
            cdp_session,
            target_id,
            store: Arc::clone(&self.store),
            events: self.events.clone(),
            rate_gate: options.requests_per_second.map(RequestRateGate::new),
            requests_reserved: AtomicU32::new(0),
            in_flight: AtomicUsize::new(0),
            dialog_tx,
            closed: AtomicBool::new(false),
            close_reason: Mutex::new(None),
            action_lock: tokio::sync::Mutex::new(()),
            state: Mutex::new(SessionState {
                last_activity: now,
                last_activity_ms: now_ms(),
                current_action: ctx.clone(),
                actions: VecDeque::new(),
                network: VecDeque::new(),
                network_seq: 0,
                counters: Counters::default(),
                blocked_by_reason: HashMap::new(),
                console: VecDeque::new(),
                console_seq: 0,
                dialogs: VecDeque::new(),
                dialog_seq: 0,
                pending_dialog: None,
                downloads: Vec::new(),
                world_ctx: None,
                ref_high_water: 0,
                url: "about:blank".into(),
                title: String::new(),
                last_network_activity: now,
                screenshot: None,
                authenticators: Vec::new(),
                webauthn_enabled: false,
                crashed: None,
            }),
            process: Mutex::new(None),
        });
        handles.pump = Some(tokio::spawn(run_pump(Arc::clone(&session), events, overflow)));
        *session.process.lock().unwrap() = Some(handles);
        self.sessions.lock().unwrap().insert(session.id.clone(), Arc::clone(&session));
        Ok(session)
    }
}

async fn run_pump(session: Arc<InteractiveSession>, mut events: mpsc::Receiver<Value>, overflow: Arc<AtomicBool>) {
    let permits = Arc::new(Semaphore::new(CONCURRENT_REQUESTS));
    while let Some(value) = events.recv().await {
        session.on_event(value, &permits);
    }
    if !session.is_closed() {
        let reason = if overflow.load(Ordering::SeqCst) { "Chrome DevTools event limit exceeded" } else { "Chrome DevTools connection closed" };
        session.st().crashed.get_or_insert_with(|| reason.to_string());
    }
}

/// The page agent, installed once per document in the isolated world. It never modifies the
/// page's DOM; element references live in a WeakMap inside the isolated world.
const AGENT_JS: &str = r#"if (!globalThis.__spidertronAgent) globalThis.__spidertronAgent = ((base) => {
  let next = base + 1;
  const ids = new WeakMap();
  const els = new Map();
  const refOf = (el) => { let id = ids.get(el); if (!id) { id = 'e' + (next++); ids.set(el, id); els.set(id, new WeakRef(el)); } return id; };
  const collapse = (s, n) => String(s || '').replace(/\s+/g, ' ').trim().slice(0, n);
  const ATTRS = ['role','aria-label','aria-hidden','aria-checked','aria-selected','aria-expanded','aria-disabled','aria-level','aria-pressed','type','name','id','href','placeholder','alt','title','tabindex','multiple','size','data-testid'];
  const SKIP = new Set(['script','style','noscript','template','head','meta','link','base','title']);
  const CONTENT_TAGS = new Set(['a','button','summary','h1','h2','h3','h4','h5','h6','option','td','th','li','legend','caption']);
  const LABELLED = new Set(['INPUT','SELECT','TEXTAREA','BUTTON','METER','PROGRESS','OUTPUT']);
  const visibleBox = (el) => {
    if (el.tagName === 'OPTION' || el.tagName === 'OPTGROUP') { const s = el.closest('select'); return s ? visibleBox(s) : true; }
    if (!el.getClientRects().length) return false;
    const st = getComputedStyle(el);
    return st.visibility !== 'hidden' && st.visibility !== 'collapse';
  };
  const labelOf = (el) => {
    const by = el.getAttribute('aria-labelledby');
    if (by) return collapse(by.split(/\s+/).map(id => { const t = document.getElementById(id); return t ? t.textContent : ''; }).join(' '), 300);
    if (el.labels && el.labels.length) return collapse(Array.from(el.labels).map(l => l.innerText || l.textContent).join(' '), 300);
    return '';
  };
  const valueOf = (el) => {
    if (el.tagName === 'INPUT') {
      const t = String(el.type || '').toLowerCase();
      if (['checkbox','radio','file','hidden'].includes(t)) return null;
      if (t === 'password') return el.value ? '•'.repeat(Math.min(el.value.length, 12)) : '';
      return String(el.value).slice(0, 300);
    }
    if (el.tagName === 'TEXTAREA') return String(el.value).slice(0, 300);
    if (el.tagName === 'SELECT') return Array.from(el.selectedOptions).map(o => collapse(o.textContent, 80)).join(', ');
    return null;
  };
  const describe = (el) => el ? (el.tagName.toLowerCase() + (el.id ? '#' + el.id : '')) : 'nothing';
  function snapshot(opts) {
    const out = []; let truncated = false;
    const root = document.body || document.documentElement;
    const result = (extra) => Object.assign({url: location.href, title: document.title, elements: out, max_ref: next - 1, truncated,
      iframes: document.querySelectorAll('iframe, frame').length}, extra);
    if (!root) return result({});
    const stack = [[root, null]];
    while (stack.length) {
      const [el, parent] = stack.pop();
      const tag = el.tagName.toLowerCase();
      if (SKIP.has(tag)) continue;
      if (out.length >= opts.max_elements) { truncated = true; break; }
      const ref = refOf(el);
      const attrs = {};
      for (const a of ATTRS) if (el.hasAttribute(a)) attrs[a] = String(el.getAttribute(a)).slice(0, 300);
      let text = '';
      for (const n of el.childNodes) if (n.nodeType === 3) text += n.data + ' ';
      const st = getComputedStyle(el);
      const parentEl = el.parentElement;
      const pointer = st.cursor === 'pointer' && !(parentEl && getComputedStyle(parentEl).cursor === 'pointer');
      const item = {ref, parent, tag, attrs, text: collapse(text, 300), visible: visibleBox(el),
        disabled: !!(el.matches && el.matches(':disabled')),
        editable: !!el.isContentEditable && !(parentEl && parentEl.isContentEditable),
        clickable: el.hasAttribute('onclick') || pointer};
      if (CONTENT_TAGS.has(tag) || attrs.role) item.content = collapse(el.innerText || el.textContent, 300);
      if (LABELLED.has(el.tagName) || el.hasAttribute('aria-labelledby')) { const l = labelOf(el); if (l) item.label = l; }
      const value = valueOf(el); if (value !== null) item.value = value;
      if (el.tagName === 'INPUT' && ['checkbox','radio'].includes(String(el.type).toLowerCase())) item.checked = el.checked;
      out.push(item);
      const kids = [];
      for (const c of el.children) kids.push([c, ref]);
      if (el.shadowRoot) for (const c of el.shadowRoot.children) kids.push([c, ref]);
      for (let i = kids.length - 1; i >= 0; i--) stack.push(kids[i]);
    }
    if (!opts.html_chars) return result({html: null, html_length: null});
    const html = document.documentElement ? document.documentElement.outerHTML : '';
    return result({html: html.slice(0, opts.html_chars), html_length: html.length});
  }
  function resolve(t) {
    if (t.ref) {
      const w = els.get(t.ref); const el = w && w.deref();
      if (!el || !el.isConnected) throw new Error('element ref ' + t.ref + ' is stale or not from this page; take a new snapshot');
      return el;
    }
    let el;
    try { el = document.querySelector(t.selector); } catch (e) { throw new Error('invalid CSS selector: ' + t.selector); }
    if (!el) throw new Error('no element matches selector ' + t.selector);
    return el;
  }
  function point(t) {
    const el = resolve(t);
    el.scrollIntoView({block: 'center', inline: 'center', behavior: 'instant'});
    const r = el.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) return {visible: false, element: describe(el)};
    const x = r.left + r.width / 2, y = r.top + r.height / 2;
    let hit = document.elementFromPoint(x, y);
    while (hit && hit.shadowRoot) { const inner = hit.shadowRoot.elementFromPoint(x, y); if (!inner || inner === hit) break; hit = inner; }
    const host = hit && hit.getRootNode() !== document ? hit.getRootNode().host : null;
    const hittable = !!hit && (hit === el || el.contains(hit) || (host !== null && (host === el || el.contains(host))));
    return {visible: true, x, y, hittable, element: describe(el), covered_by: hittable ? null : describe(hit)};
  }
  function domClick(t) { const el = resolve(t); setTimeout(() => el.click(), 0); return {element: describe(el)}; }
  function focus(t) { const el = resolve(t); el.focus(); return {element: describe(el)}; }
  function fill(t, value) {
    const el = resolve(t);
    if (el.matches(':disabled')) throw new Error(describe(el) + ' is disabled');
    el.scrollIntoView({block: 'center', behavior: 'instant'});
    el.focus();
    if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
      const type = String(el.type || '').toLowerCase();
      if (['checkbox','radio','file','submit','button','image','reset','hidden'].includes(type)) throw new Error('cannot fill an input of type ' + type + '; use click or select');
      if (el.readOnly) throw new Error(describe(el) + ' is read-only');
      const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, value);
    } else if (el.isContentEditable) {
      el.textContent = value;
    } else {
      throw new Error(describe(el) + ' is not a text field or contenteditable element');
    }
    el.dispatchEvent(new InputEvent('input', {bubbles: true, composed: true, inputType: 'insertText', data: value}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
    return {element: describe(el)};
  }
  function select(t, values) {
    const el = resolve(t);
    if (!(el instanceof HTMLSelectElement)) throw new Error(describe(el) + ' is not a <select> element');
    if (el.matches(':disabled')) throw new Error(describe(el) + ' is disabled');
    const options = Array.from(el.options); const picked = [];
    for (const v of values) {
      const o = options.find(o => o.value === v) || options.find(o => collapse(o.textContent, 1000) === v);
      if (!o) throw new Error('no option with value or label ' + JSON.stringify(v));
      picked.push(o);
    }
    if (!el.multiple && picked.length > 1) throw new Error('this <select> takes one value');
    for (const o of options) o.selected = picked.includes(o);
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
    return {element: describe(el), selected: picked.map(o => o.value)};
  }
  function query(selector, state) {
    let el;
    try { el = document.querySelector(selector); } catch (e) { throw new Error('invalid CSS selector: ' + selector); }
    if (state === 'detached') return !el;
    if (state === 'attached') return !!el;
    const vis = !!el && visibleBox(el);
    return state === 'hidden' ? !vis : vis;
  }
  function storage(kind, op, key, value) {
    const s = kind === 'session' ? sessionStorage : localStorage;
    if (op === 'get') {
      if (key !== null) return {origin: location.origin, key, value: s.getItem(key)};
      const entries = {};
      for (let i = 0; i < Math.min(s.length, 512); i++) { const k = s.key(i); entries[k] = String(s.getItem(k)).slice(0, 8192); }
      return {origin: location.origin, entries, count: s.length};
    }
    if (op === 'set') { s.setItem(key, value); return {origin: location.origin}; }
    if (op === 'remove') { s.removeItem(key); return {origin: location.origin}; }
    s.clear(); return {origin: location.origin};
  }
  function ready() { return {ready_state: document.readyState, url: location.href, title: document.title}; }
  return {snapshot, point, domClick, focus, fill, select, query, storage, ready};
})(__BASE__);"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_targets_keep_chrome_serialization() {
        assert_eq!(raw_request_target("http://h:1/a/b?x=1#frag"), "/a/b?x=1");
        assert_eq!(raw_request_target("http://h:1"), "/");
        assert_eq!(raw_request_target("http://h:1?q"), "/?q");
        assert_eq!(raw_request_target("https://h/%2e%2e/x"), "/%2e%2e/x");
    }

    /// The group kill reaches every member of Chrome's group and nothing outside it.
    #[cfg(target_os = "linux")]
    #[test]
    fn kill_process_group_stops_the_whole_group_and_nothing_else() {
        use std::io::BufRead;
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        use std::process::{Command, Stdio};

        // A group leader with one background member, like Chrome and a renderer.
        let mut group = Command::new("sh")
            .args(["-c", "sleep 30 >/dev/null 2>&1 & echo $!; wait"])
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the group leader");
        // A bystander in another group must survive. No stdio of its own, so a failing run
        // cannot hold the harness output open.
        let mut bystander = Command::new("sleep")
            .arg("30")
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the bystander");
        let mut line = String::new();
        let member: Option<u32> = std::io::BufReader::new(group.stdout.take().expect("leader stdout"))
            .read_line(&mut line)
            .ok()
            .and_then(|_| line.trim().parse().ok());

        kill_process_group(Some(group.id()));

        // Observe everything first and clean up before asserting, so a failure leaves nothing behind.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let leader_signal = loop {
            match group.try_wait() {
                Ok(Some(status)) => break status.signal(),
                Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
                _ => break None,
            }
        };
        while member.is_some_and(process_alive) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let member_alive = member.is_some_and(process_alive);
        let bystander_alive = matches!(bystander.try_wait(), Ok(None));
        let _ = bystander.kill();
        let _ = bystander.wait();
        if leader_signal.is_none() {
            let _ = group.kill();
            let _ = group.wait();
        }
        if let (true, Some(pid)) = (member_alive, member) {
            kill_process(pid);
        }

        assert!(member.is_some(), "the group leader did not report its member's pid");
        assert_eq!(leader_signal, Some(libc::SIGKILL), "the group leader was not killed by SIGKILL");
        assert!(!member_alive, "a member of the group outlived the group kill");
        assert!(bystander_alive, "a process outside the group was killed");
    }
}
