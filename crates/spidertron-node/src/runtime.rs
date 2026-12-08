use crate::api::build_router;
use crate::identity::{NodeIdentity, PeerLayerStatus};
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, ActorKind, UNATTRIBUTED_ACTOR};
use spidertron_core::auth::{
    generate_scoped_token, hash_token_sha256, ApiTokenPublicView, ApiTokenRecord, ApiTokenRole,
    AuthContext,
};
use spidertron_core::pairing::{
    grant_role, NewPairing, PairingBook, PairingError, PairingPolicy, PairingPoll,
    PairingRequestView,
};
use spidertron_core::node_discovery::{DiscoveryConfig, NodeRecord};
use spidertron_core::routing::ListenerSpec;
use spidertron_core::updater::{
    self, ApplyOutcome, CheckOutcome, UpdateEvent, UpdatePhase, UpdateStatusSnapshot,
};
use spidertron_proxy::{
    AutomateRunner, CertificateAuthority, InterceptController, NodeEvent, OastManager,
    ProxyContext, ProxyCredentialIdentity, ProxyCredentialResolver, ProxyServer, QuickScanRunner,
    WireReadLimits, WsActiveRegistry,
};
use spidertron_store::{open_store, ActionRecord, ProjectStore, SqliteStore, StorageConfig};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio::task::AbortHandle;
use tracing::{info, warn};

const META_API_TOKENS_KEY: &str = "api_tokens_v1";
const META_PAIRING_POLICY_KEY: &str = "agent_pairing_policy_v1";

tokio::task_local! {
    pub static ACTIVE_AUTH_CONTEXT: AuthContext;
}

/// Name prefix of a credential minted by pairing; it marks the holder as an agent.
pub const PAIRED_TOKEN_PREFIX: &str = "paired:";

#[derive(Debug, Clone, Serialize)]
pub struct AgentSeen {
    pub at_ms: i64,
    pub project_id: Option<String>,
    pub request: String,
}

pub fn current_auth_context() -> Option<AuthContext> {
    ACTIVE_AUTH_CONTEXT.try_with(|c| c.clone()).ok()
}

/// Verifies a paired agent's credential presented as the proxy password
/// (`Proxy-Authorization: Basic <task>:<spdr_ token>`). Only an active (not revoked, not
/// expired) pairing credential granted `project_id` verifies; the identity is the agent's
/// principal, exactly as on the Control API. Operator and other scoped tokens do not verify
/// here, so the proxy never turns a shared credential into a named person.
fn paired_agent_proxy_resolver(store: Arc<dyn ProjectStore>) -> ProxyCredentialResolver {
    Arc::new(move |secret: &str, project_id: &str| {
        let digest = hash_token_sha256(secret);
        let tokens: Vec<ApiTokenRecord> = store
            .get_meta(META_API_TOKENS_KEY)
            .ok()
            .flatten()
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default();
        let rec = tokens.into_iter().find(|t| t.token_sha256 == digest)?;
        let live = !rec.revoked && !rec.expires_at_ms.is_some_and(|at| at <= now_ms());
        let granted = rec.project_ids.is_empty() || rec.project_ids.iter().any(|p| p == project_id);
        (rec.name.starts_with(PAIRED_TOKEN_PREFIX) && live && granted).then(|| ProxyCredentialIdentity {
            actor_name: rec.principal,
            actor_kind: ActorKind::Agent,
        })
    })
}

/// Wire-compatible sequenced wrapper around `NodeEvent` (`seq`, `timestamp_ms`, `type`, `data`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequencedNodeEvent {
    pub seq: u64,
    pub timestamp_ms: i64,
    #[serde(flatten)]
    pub event: NodeEvent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventBatchResponse {
    pub latest_seq: u64,
    pub oldest_available_seq: Option<u64>,
    pub resync_required: bool,
    pub events: Vec<SequencedNodeEvent>,
}

pub fn event_project_id(ev: &NodeEvent) -> Option<&str> {
    match ev {
        NodeEvent::ExchangeRecorded(e) => Some(&e.project_id),
        NodeEvent::WsFrameRecorded(f) => Some(&f.project_id),
        NodeEvent::InterceptQueued(p) => Some(&p.project_id),
        NodeEvent::InterceptResolved { .. } => None,
        NodeEvent::InterceptStateChanged { .. } => None,
        NodeEvent::FuzzJobUpdated(j) => Some(&j.project_id),
        NodeEvent::FuzzResultRecorded(r) => Some(&r.project_id),
        NodeEvent::QuickScanUpdated(q) => Some(&q.project_id),
        NodeEvent::FindingRecorded(f) => Some(&f.project_id),
        NodeEvent::ActionRecorded(a) => Some(&a.project_id),
        NodeEvent::UpdateStatusChanged(_) => None,
        NodeEvent::PairingUpdated(_) => None,
        NodeEvent::StreamChunk { project_id, .. } => Some(project_id),
    }
}

pub fn event_allowed_for_auth(ev: &NodeEvent, auth: &AuthContext) -> bool {
    // Who is asking to pair is the operator's business, not another agent's.
    if matches!(ev, NodeEvent::PairingUpdated(_)) {
        return auth.role == ApiTokenRole::Admin && auth.allowed_projects.is_empty();
    }
    if auth.allowed_projects.is_empty() {
        return true;
    }
    match event_project_id(ev) {
        Some(pid) => auth.allows_project(pid),
        None => true,
    }
}

/// Monotonically sequenced bounded event ring buffer supporting deterministic cursor replay
/// and explicit `resync_required` signaling when a reconnecting client falls behind retention.
pub struct SequencedEventLog {
    ingest_rx: Mutex<broadcast::Receiver<NodeEvent>>,
    capacity: AtomicUsize,
    next_seq: AtomicU64,
    buffer: Mutex<VecDeque<SequencedNodeEvent>>,
    tx: broadcast::Sender<SequencedNodeEvent>,
}

impl SequencedEventLog {
    pub fn new(raw_events: &broadcast::Sender<NodeEvent>, capacity: usize) -> Self {
        let (tx, _) = broadcast::channel::<SequencedNodeEvent>(1024);
        Self {
            ingest_rx: Mutex::new(raw_events.subscribe()),
            capacity: AtomicUsize::new(capacity.max(1)),
            next_seq: AtomicU64::new(1),
            buffer: Mutex::new(VecDeque::with_capacity(capacity.clamp(16, 4096))),
            tx,
        }
    }

    pub fn set_capacity(&self, cap: usize) {
        let cap = cap.max(1);
        self.capacity.store(cap, Ordering::SeqCst);
        let mut buf = self.buffer.lock().unwrap();
        while buf.len() > cap {
            buf.pop_front();
        }
    }

    /// Synchronously drain any newly emitted raw `NodeEvent`s into the sequenced ring buffer.
    /// Called both by the live background forwarder and synchronously before `/api/events` or
    /// `/api/ws` queries so cursors never race with just-completed API requests.
    pub fn sync_from_raw(&self) {
        let mut rx = self.ingest_rx.lock().unwrap();
        loop {
            match rx.try_recv() {
                Ok(ev) => self.push_event(ev),
                Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    }

    pub fn push_event(&self, event: NodeEvent) {
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let wrapped = SequencedNodeEvent {
            seq,
            timestamp_ms: now_ms(),
            event,
        };
        let cap = self.capacity.load(Ordering::Relaxed).max(1);
        {
            let mut buf = self.buffer.lock().unwrap();
            buf.push_back(wrapped.clone());
            while buf.len() > cap {
                buf.pop_front();
            }
        }
        let _ = self.tx.send(wrapped);
    }

    pub fn latest_seq(&self) -> u64 {
        self.sync_from_raw();
        self.next_seq.load(Ordering::SeqCst).saturating_sub(1)
    }

    pub fn query_since(&self, since: u64, limit: usize, auth: &AuthContext) -> EventBatchResponse {
        self.sync_from_raw();
        let buf = self.buffer.lock().unwrap();
        let latest = self.next_seq.load(Ordering::SeqCst).saturating_sub(1);
        let oldest = buf.front().map(|e| e.seq);
        let resync_required = since > 0
            && match oldest {
                Some(old) => since.saturating_add(1) < old,
                None => since < latest,
            };
        let cap = limit.clamp(1, 2000);
        let events: Vec<SequencedNodeEvent> = buf
            .iter()
            .filter(|e| e.seq > since && event_allowed_for_auth(&e.event, auth))
            .take(cap)
            .cloned()
            .collect();
        EventBatchResponse {
            latest_seq: latest,
            oldest_available_seq: oldest,
            resync_required,
            events,
        }
    }

    /// Subscribe to live sequenced events while atomically capturing any missed backlog since `since`.
    pub fn subscribe_from(
        &self,
        since: Option<u64>,
        auth: &AuthContext,
    ) -> (
        Vec<SequencedNodeEvent>,
        Option<(u64, Option<u64>, u64)>,
        broadcast::Receiver<SequencedNodeEvent>,
    ) {
        self.sync_from_raw();
        let rx = self.tx.subscribe();
        let Some(cursor) = since else {
            return (Vec::new(), None, rx);
        };
        let buf = self.buffer.lock().unwrap();
        let latest = self.next_seq.load(Ordering::SeqCst).saturating_sub(1);
        let oldest = buf.front().map(|e| e.seq);
        let resync = if cursor > 0
            && match oldest {
                Some(old) => cursor.saturating_add(1) < old,
                None => cursor < latest,
            } {
            Some((cursor, oldest, latest))
        } else {
            None
        };
        let backlog: Vec<SequencedNodeEvent> = buf
            .iter()
            .filter(|e| e.seq > cursor && event_allowed_for_auth(&e.event, auth))
            .cloned()
            .collect();
        (backlog, resync, rx)
    }
}

#[derive(Debug, Clone)]
pub struct CachedIdempotentResponse {
    pub request_hash: String,
    pub body: serde_json::Value,
}

#[derive(Default)]
pub struct IdempotencyCache {
    order: VecDeque<String>,
    entries: HashMap<String, CachedIdempotentResponse>,
}

impl IdempotencyCache {
    const MAX_ENTRIES: usize = 512;

    pub fn lookup(&self, key: &str, request_hash: &str) -> Result<Option<serde_json::Value>, String> {
        let Some(entry) = self.entries.get(key) else {
            return Ok(None);
        };
        if entry.request_hash != request_hash {
            return Err(
                "Idempotency-Key was already used with different request parameters".to_string(),
            );
        }
        Ok(Some(entry.body.clone()))
    }

    pub fn insert(&mut self, key: String, request_hash: String, body: serde_json::Value) {
        if !self.entries.contains_key(&key) {
            self.order.push_back(key.clone());
        }
        self.entries
            .insert(key, CachedIdempotentResponse { request_hash, body });
        while self.entries.len() > Self::MAX_ENTRIES {
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
            } else {
                break;
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub api_addr: String,
    pub proxy_addr: String,
    pub db_path: Option<PathBuf>,
    /// Optional PostgreSQL connection string (`postgres://...`); takes precedence over `db_path`.
    pub database_url: Option<String>,
    pub auth_token: Option<String>,
    pub upstream_proxy: Option<String>,
    pub default_project_name: String,
    /// Explicitly disable background automatic update checks even if `.spidertron-auto-update` exists.
    pub no_auto_update: bool,
    /// Where to publish this node's local discovery record (see
    /// `spidertron_core::node_discovery`). `None` writes nothing, which is what in-process
    /// test nodes use; `spidertrond` and the desktop set it.
    pub discovery: Option<DiscoveryConfig>,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            api_addr: "127.0.0.1:8443".into(),
            proxy_addr: "127.0.0.1:8080".into(),
            db_path: None,
            database_url: None,
            auth_token: None,
            upstream_proxy: None,
            default_project_name: "default".into(),
            no_auto_update: true,
            discovery: None,
        }
    }
}

pub struct NodeRuntime {
    pub store: Arc<dyn ProjectStore>,
    pub proxy_ctx: Arc<ProxyContext>,
    pub event_log: Arc<SequencedEventLog>,
    pub idempotency: Mutex<IdempotencyCache>,
    pub automate: Arc<AutomateRunner>,
    pub quickscan: Arc<QuickScanRunner>,
    pub oast: Arc<OastManager>,
    /// Interactive project-bound browser sessions (R2).
    pub browser: Arc<spidertron_proxy::browser_sessions::BrowserSessionManager>,
    pub identity: NodeIdentity,
    pub peer_status: PeerLayerStatus,
    pub auth_token: Option<String>,
    pub proxy_listen_addr: RwLock<String>,
    pub extra_listeners: Mutex<HashMap<String, ProxyServer>>,
    pub update_status: RwLock<UpdateStatusSnapshot>,
    pub pairing: Mutex<PairingBook>,
    /// Last authenticated request of each paired agent, by credential id. In memory only.
    pub agent_seen: Mutex<HashMap<String, AgentSeen>>,
    pub update_target_exe: Option<PathBuf>,
    /// Random per start; `/api/health` reports it so a client can tell this node's port from
    /// a port that another program took over.
    pub instance_id: String,
    /// The published discovery record and its file, when this node publishes one.
    discovery_record: Mutex<Option<(PathBuf, NodeRecord)>>,
    update_mutex: Arc<tokio::sync::Mutex<()>>,
    restart_hook: RwLock<Option<Arc<dyn Fn() -> Result<(), String> + Send + Sync>>>,
}

impl NodeRuntime {
    fn load_api_tokens_raw(&self) -> Vec<ApiTokenRecord> {
        self.store
            .get_meta(META_API_TOKENS_KEY)
            .ok()
            .flatten()
            .and_then(|json| serde_json::from_str::<Vec<ApiTokenRecord>>(&json).ok())
            .unwrap_or_default()
    }

    fn save_api_tokens_raw(&self, tokens: &[ApiTokenRecord]) -> Result<(), String> {
        let json = serde_json::to_string(tokens).map_err(|e| e.to_string())?;
        self.store
            .set_meta(META_API_TOKENS_KEY, &json)
            .map_err(|e| e.to_string())
    }

    pub fn list_api_tokens(&self) -> Vec<ApiTokenPublicView> {
        self.load_api_tokens_raw()
            .iter()
            .map(ApiTokenPublicView::from)
            .collect()
    }

    pub fn create_api_token(
        &self,
        name: String,
        principal: String,
        role: ApiTokenRole,
        project_ids: Vec<String>,
        expires_at_ms: Option<i64>,
    ) -> Result<(ApiTokenPublicView, String), String> {
        let principal = principal.trim().to_string();
        if principal.is_empty() {
            return Err("principal must not be empty".to_string());
        }
        let clean_name = if name.trim().is_empty() {
            format!("{principal}-{}", role.as_str())
        } else {
            name.trim().to_string()
        };
        let plaintext = generate_scoped_token();
        let prefix = plaintext.chars().take(12).collect::<String>();
        let rec = ApiTokenRecord {
            id: new_id(),
            name: clean_name,
            principal,
            role,
            project_ids: project_ids
                .into_iter()
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect(),
            token_prefix: prefix,
            token_sha256: hash_token_sha256(&plaintext),
            revoked: false,
            created_at_ms: now_ms(),
            expires_at_ms,
            revoked_at_ms: None,
        };
        let mut all = self.load_api_tokens_raw();
        let view = ApiTokenPublicView::from(&rec);
        all.push(rec);
        self.save_api_tokens_raw(&all)?;
        Ok((view, plaintext))
    }

    pub fn revoke_api_token(&self, token_id: &str) -> Result<ApiTokenPublicView, String> {
        let mut all = self.load_api_tokens_raw();
        let Some(found) = all.iter_mut().find(|t| t.id == token_id) else {
            return Err(format!("token '{token_id}' not found"));
        };
        found.revoked = true;
        found.revoked_at_ms = Some(now_ms());
        let view = ApiTokenPublicView::from(&*found);
        self.save_api_tokens_raw(&all)?;
        Ok(view)
    }

    // --- Agent pairing ---

    pub fn pairing_policy(&self) -> PairingPolicy {
        self.store.get_meta(META_PAIRING_POLICY_KEY).ok().flatten()
            .and_then(|json| serde_json::from_str::<PairingPolicy>(&json).ok())
            .filter(|policy| policy.validate().is_ok())
            .unwrap_or_default()
    }

    pub fn set_pairing_policy(&self, policy: &PairingPolicy) -> Result<(), String> {
        policy.validate()?;
        let json = serde_json::to_string(policy).map_err(|e| e.to_string())?;
        self.store.set_meta(META_PAIRING_POLICY_KEY, &json).map_err(|e| e.to_string())
    }

    fn pairing_attribution(decided_by: &str) -> ActorAttribution {
        // The decision arrives over the Control API from an operator credential.
        ActorAttribution::new(decided_by, ActorKind::Human, None)
            .with_basis(spidertron_core::attribution::AttributionBasis::OperatorClaim)
    }

    fn pairing_publish(&self, view: &PairingRequestView) {
        let _ = self.proxy_ctx.events.send(NodeEvent::PairingUpdated(view.clone()));
        self.event_log.sync_from_raw();
    }

    /// Expires overdue requests and revokes approved tokens nobody collected.
    pub fn pairing_sweep(&self) {
        let (changed, uncollected) = self.pairing.lock().unwrap().sweep(now_ms());
        for token_id in uncollected {
            let _ = self.revoke_api_token(&token_id);
        }
        for view in &changed {
            self.pairing_publish(view);
        }
    }

    pub fn pairing_list(&self) -> Vec<PairingRequestView> {
        self.pairing_sweep();
        self.pairing.lock().unwrap().list()
    }

    /// Turns project names or ids into ids; nothing listed means the active project.
    pub fn resolve_project_refs(&self, refs: &[String]) -> Result<Vec<String>, String> {
        let refs: Vec<&str> = refs.iter().map(|r| r.trim()).filter(|r| !r.is_empty()).collect();
        if refs.is_empty() {
            return Ok(vec![self.proxy_ctx.current_project_id()]);
        }
        if refs.len() > spidertron_core::pairing::MAX_REQUESTED_PROJECTS {
            return Err(format!("at most {} projects per request", spidertron_core::pairing::MAX_REQUESTED_PROJECTS));
        }
        let projects = self.store.list_projects().map_err(|e| e.to_string())?;
        let mut ids = Vec::new();
        for wanted in refs {
            let found = projects.iter().find(|p| p.id == wanted)
                .or_else(|| projects.iter().find(|p| p.name.eq_ignore_ascii_case(wanted)))
                .ok_or_else(|| format!("unknown project '{wanted}'"))?;
            if !ids.contains(&found.id) {
                ids.push(found.id.clone());
            }
        }
        Ok(ids)
    }

    /// The live credential of a paired agent, if `token_id` is one.
    pub fn paired_agent_token(&self, token_id: &str) -> Option<ApiTokenRecord> {
        self.load_api_tokens_raw().into_iter()
            .find(|t| t.id == token_id && t.name.starts_with(PAIRED_TOKEN_PREFIX))
    }

    /// The agent behind the current request, when it authenticated with a pairing credential.
    pub fn current_paired_agent(&self) -> Option<ApiTokenRecord> {
        let token_id = current_auth_context()?.token_id?;
        self.paired_agent_token(&token_id)
    }

    fn add_api_token_projects(&self, token_id: &str, project_ids: &[String]) -> Result<ApiTokenPublicView, String> {
        let mut all = self.load_api_tokens_raw();
        let now = now_ms();
        let Some(found) = all.iter_mut().find(|t| t.id == token_id) else {
            return Err(format!("token '{token_id}' not found"));
        };
        if found.revoked || found.expires_at_ms.is_some_and(|at| at <= now) {
            return Err("the agent's credential is revoked or expired; it has to pair again".into());
        }
        // An empty list means every project, so there is nothing to add to it.
        if !found.project_ids.is_empty() {
            for id in project_ids {
                if !found.project_ids.contains(id) {
                    found.project_ids.push(id.clone());
                }
            }
        }
        let view = ApiTokenPublicView::from(&*found);
        self.save_api_tokens_raw(&all)?;
        Ok(view)
    }

    /// Takes projects away from a paired agent; with none left the credential is revoked.
    pub fn remove_agent_project(&self, token_id: &str, project_id: &str) -> Result<ApiTokenPublicView, String> {
        let mut all = self.load_api_tokens_raw();
        let Some(found) = all.iter_mut().find(|t| t.id == token_id && t.name.starts_with(PAIRED_TOKEN_PREFIX)) else {
            return Err(format!("agent credential '{token_id}' not found"));
        };
        if found.project_ids.is_empty() {
            return Err("this credential is not limited to projects".into());
        }
        found.project_ids.retain(|id| id != project_id);
        if found.project_ids.is_empty() {
            // Never leave an empty list behind: it would mean every project.
            found.project_ids.push(project_id.to_string());
            found.revoked = true;
            found.revoked_at_ms = Some(now_ms());
        }
        let view = ApiTokenPublicView::from(&*found);
        self.save_api_tokens_raw(&all)?;
        Ok(view)
    }

    pub fn note_agent_request(&self, token_id: &str, method: &str, path: &str) {
        let project_id = path.strip_prefix("/api/projects/")
            .and_then(|rest| rest.split('/').next())
            .filter(|id| !id.is_empty())
            .map(str::to_string);
        let mut seen = self.agent_seen.lock().unwrap();
        if seen.len() > 512 {
            seen.clear();
        }
        let previous = seen.get(token_id).and_then(|s| s.project_id.clone());
        seen.insert(token_id.to_string(), AgentSeen {
            at_ms: now_ms(), project_id: project_id.or(previous), request: format!("{method} {path}"),
        });
    }

    /// A pairing request. From an agent without a credential it asks for a new one; from a
    /// paired agent (`existing`) it asks for more projects on the credential it holds. The
    /// policy may decide it at once.
    pub fn pairing_request(
        &self, agent_name: &str, requested_role: ApiTokenRole, project_refs: &[String],
        existing: Option<&ApiTokenRecord>, remote_addr: Option<String>,
    ) -> Result<NewPairing, String> {
        self.pairing_sweep();
        let mut project_ids = self.resolve_project_refs(project_refs)?;
        let (name, role) = match existing {
            Some(token) => {
                project_ids.retain(|id| !token.project_ids.contains(id));
                if token.project_ids.is_empty() || project_ids.is_empty() {
                    return Err("this credential already has access to those projects".into());
                }
                (token.principal.as_str(), token.role)
            }
            None => (agent_name, requested_role),
        };
        let mut new = self.pairing.lock().unwrap()
            .request(new_id(), name, role, project_ids.clone(), existing.map(|t| t.id.clone()), remote_addr, now_ms())
            .map_err(|e| e.to_string())?;
        for pid in &project_ids {
            self.record_action(
                // The agent has no credential yet: the name is its own unverified claim.
                pid, &ActorAttribution::new(&new.view.agent_name, ActorKind::Agent, None)
                    .with_basis(spidertron_core::attribution::AttributionBasis::Unauthenticated),
                "pairing.request", "pairing", &new.view.id,
                format!("Agent '{}' asked for access (code {})", new.view.agent_name, new.view.pairing_code),
                serde_json::json!({ "requested_role": new.view.requested_role, "remote_addr": new.view.remote_addr,
                    "project_ids": project_ids, "existing_token_id": new.view.existing_token_id }),
            );
        }
        let decided = match self.pairing_policy().decision_for(&project_ids) {
            None => None,
            Some(true) => self.pairing_approve(&new.view.id, "policy", None, None).ok(),
            Some(false) => self.pairing_reject(&new.view.id, "policy").ok(),
        };
        match decided {
            Some(view) => new.view = view,
            None => self.pairing_publish(&new.view),
        }
        Ok(new)
    }

    /// Grants the requested projects: a new credential for a new agent, or more projects on
    /// the credential a paired agent already holds. `role` can only narrow what the policy
    /// allows and what the agent asked for. `lifetime_secs` overrides the policy's lifetime;
    /// `Some(0)` means no expiry.
    pub fn pairing_approve(
        &self, id: &str, decided_by: &str, role: Option<ApiTokenRole>, lifetime_secs: Option<i64>,
    ) -> Result<PairingRequestView, String> {
        self.pairing_sweep();
        let policy = self.pairing_policy();
        let pending = self.pairing.lock().unwrap().get(id).ok_or_else(|| PairingError::NotFound.to_string())?;
        if pending.status != spidertron_core::pairing::PairingStatus::Pending {
            return Err(PairingError::NotPending.to_string());
        }
        // A project deleted while the request waited is not granted.
        let known: Vec<String> = self.store.list_projects().map_err(|e| e.to_string())?.into_iter().map(|p| p.id).collect();
        let project_ids: Vec<String> = pending.project_ids.iter().filter(|id| known.contains(id)).cloned().collect();
        if project_ids.is_empty() {
            return Err("none of the requested projects exist any more".into());
        }
        let (granted, token_id, plaintext, expires_at_ms) = if let Some(existing) = pending.existing_token_id.clone() {
            let widened = self.add_api_token_projects(&existing, &project_ids)?;
            (widened.role, widened.id, None, widened.expires_at_ms)
        } else {
            let ceiling = role.unwrap_or(policy.role);
            if ceiling == ApiTokenRole::Admin {
                return Err("pairing never grants the admin role".into());
            }
            let granted = grant_role(pending.requested_role, ceiling);
            let lifetime = match lifetime_secs {
                Some(0) => None,
                Some(secs) => Some(secs),
                None => policy.token_lifetime_secs,
            };
            spidertron_core::pairing::validate_lifetime(lifetime)?;
            let (credential, plaintext) = self.create_api_token(
                format!("{PAIRED_TOKEN_PREFIX}{}", pending.agent_name), pending.agent_name.clone(), granted,
                project_ids.clone(), lifetime.map(|secs| now_ms().saturating_add(secs.saturating_mul(1000))),
            )?;
            (granted, credential.id, Some(plaintext), credential.expires_at_ms)
        };
        let minted = plaintext.is_some();
        let approved = self.pairing.lock().unwrap()
            .approve(id, decided_by, granted, project_ids.clone(), token_id.clone(), plaintext, now_ms());
        let view = match approved {
            Ok(view) => view,
            Err(error) => {
                // Lost a race with another decision: a new token must not outlive it.
                if minted {
                    let _ = self.revoke_api_token(&token_id);
                }
                return Err(error.to_string());
            }
        };
        for pid in &project_ids {
            self.record_action(
                pid, &Self::pairing_attribution(decided_by), "pairing.approve", "pairing", id,
                format!("Approved access for agent '{}' as {} ({decided_by})", view.agent_name, granted.as_str()),
                serde_json::json!({ "token_id": token_id, "role": granted, "project_ids": project_ids,
                    "expires_at_ms": expires_at_ms, "decided_by": decided_by, "added_to_existing_credential": !minted }),
            );
        }
        self.pairing_publish(&view);
        Ok(view)
    }

    pub fn pairing_reject(&self, id: &str, decided_by: &str) -> Result<PairingRequestView, String> {
        self.pairing_sweep();
        let view = self.pairing.lock().unwrap().reject(id, decided_by, now_ms()).map_err(|e| e.to_string())?;
        let pid = self.proxy_ctx.current_project_id();
        self.record_action(
            &pid, &Self::pairing_attribution(decided_by), "pairing.reject", "pairing", id,
            format!("Rejected pairing for agent '{}' ({decided_by})", view.agent_name),
            serde_json::json!({ "decided_by": decided_by }),
        );
        self.pairing_publish(&view);
        Ok(view)
    }

    pub fn pairing_poll(&self, id: &str, secret: &str) -> Result<PairingPoll, PairingError> {
        self.pairing_sweep();
        let poll = self.pairing.lock().unwrap().poll(id, secret)?;
        if poll.token.is_some() {
            self.pairing_publish(&poll.view);
        }
        Ok(poll)
    }

    /// An agent credential the operator makes directly, without a pairing request. It is
    /// named like a paired one (`paired:<name>`), so it appears in the agents list, its holder
    /// is always attributed as that agent, project scope confinement applies and revoking it
    /// works the same way. No projects means the active project; `lifetime_secs` `None` means
    /// it does not expire.
    pub fn mint_agent_credential(
        &self, agent_name: &str, role: Option<&str>, project_refs: &[String], lifetime_secs: Option<i64>,
        by: &ActorAttribution,
    ) -> Result<(ApiTokenPublicView, String), String> {
        let name = spidertron_core::pairing::validate_agent_name(agent_name).map_err(|e| e.to_string())?;
        let role = match role.map(str::trim).filter(|s| !s.is_empty()) {
            Some(text) => ApiTokenRole::parse(text)?,
            None => ApiTokenRole::RequestGen,
        };
        if role == ApiTokenRole::Admin {
            return Err("an agent credential never has the admin role; create an admin token explicitly".into());
        }
        let project_ids = self.resolve_project_refs(project_refs)?;
        spidertron_core::pairing::validate_lifetime(lifetime_secs)?;
        let expires_at_ms = lifetime_secs.map(|secs| now_ms().saturating_add(secs.saturating_mul(1000)));
        let (view, plaintext) = self.create_api_token(
            format!("{PAIRED_TOKEN_PREFIX}{name}"), name.clone(), role, project_ids.clone(), expires_at_ms,
        )?;
        for pid in &project_ids {
            self.record_action(
                pid, by, "agents.create_credential", "token", &view.id,
                format!("Created an agent credential for '{name}' as {}", role.as_str()),
                serde_json::json!({ "token_id": view.id, "role": role, "project_ids": project_ids,
                    "expires_at_ms": expires_at_ms }),
            );
        }
        Ok((view, plaintext))
    }

    /// Every paired agent with its credential, when it was last seen and where.
    pub fn agents_overview(&self) -> serde_json::Value {
        let now = now_ms();
        let seen = self.agent_seen.lock().unwrap().clone();
        let projects = self.store.list_projects().unwrap_or_default();
        let agents: Vec<serde_json::Value> = self.load_api_tokens_raw().iter()
            .filter(|t| t.name.starts_with(PAIRED_TOKEN_PREFIX))
            .map(|t| {
                let state = if t.revoked { "revoked" } else if t.expires_at_ms.is_some_and(|at| at <= now) { "expired" } else { "active" };
                let last = seen.get(&t.id);
                serde_json::json!({
                    "name": t.principal, "token_id": t.id, "token_prefix": t.token_prefix, "role": t.role,
                    "project_ids": t.project_ids, "state": state, "created_at_ms": t.created_at_ms,
                    "expires_at_ms": t.expires_at_ms, "last_seen_ms": last.map(|s| s.at_ms),
                    "last_project_id": last.and_then(|s| s.project_id.clone()),
                    "last_request": last.map(|s| s.request.clone()),
                })
            })
            .collect();
        serde_json::json!({
            "agents": agents,
            "projects": projects.iter().map(|p| serde_json::json!({ "id": p.id, "name": p.name })).collect::<Vec<_>>(),
            "scope_enforced_project_ids": spidertron_proxy::agent_scope_enforced_projects(self.store.as_ref()),
            "active_project_id": self.proxy_ctx.current_project_id(),
        })
    }

    /// What one agent has been doing, per project it may work in: ledger entries, the tasks
    /// it created or is assigned, the scans it started and its most recent requests.
    pub fn agent_activity(&self, name: &str, limit: usize) -> serde_json::Value {
        let limit = limit.clamp(1, 500);
        let tokens: Vec<ApiTokenRecord> = self.load_api_tokens_raw().into_iter()
            .filter(|t| t.name.starts_with(PAIRED_TOKEN_PREFIX) && t.principal == name)
            .collect();
        let all_projects = self.store.list_projects().unwrap_or_default();
        let unrestricted = tokens.iter().any(|t| t.project_ids.is_empty());
        let mut per_project = Vec::new();
        for project in &all_projects {
            let actions = self.store.list_actions(&project.id, &spidertron_store::ActionFilter {
                actor_name: Some(name.to_string()), limit, ..Default::default()
            }).unwrap_or_default();
            let granted = unrestricted || tokens.iter().any(|t| t.project_ids.contains(&project.id));
            if !granted && actions.is_empty() {
                continue;
            }
            let tasks: Vec<_> = self.store.list_tasks(&project.id).unwrap_or_default().into_iter()
                .filter(|t| t.created_by == name || t.assignee == name)
                .collect();
            let scans: Vec<serde_json::Value> = self.quickscan.list_jobs(&project.id).into_iter()
                .filter(|job| job.actor_name == name)
                .take(limit)
                .map(|job| serde_json::json!({
                    "id": job.id, "target": job.target_input, "status": job.status, "phase": job.phase,
                    "pages_crawled": job.pages_crawled, "findings": job.findings_count,
                    "created_at_ms": job.created_at_ms,
                }))
                .collect();
            let exchanges = self.store.list_exchanges(&project.id, &spidertron_store::ExchangeFilter {
                actor_name: Some(name.to_string()), limit: limit.min(50), ..Default::default()
            }).unwrap_or_default();
            let refused = exchanges.iter().filter(|e| e.failure_stage == spidertron_proxy::AGENT_SCOPE_STAGE).count();
            // A proxy client or an operator can put this name on traffic without the agent's
            // credential. Only `agent_token`/`proxy_credential` rows are the agent's for sure.
            let claimed = exchanges.iter().filter(|e| !e.attribution_basis.is_verified_identity()).count();
            per_project.push(serde_json::json!({
                "project_id": project.id, "project_name": project.name, "granted": granted,
                "scope_enforced": spidertron_proxy::agent_scope_enforced(self.store.as_ref(), &project.id),
                "actions": actions, "tasks": tasks, "scans": scans,
                "recent_exchanges": exchanges.iter().map(|e| serde_json::json!({
                    "id": e.id, "sequence_num": e.sequence_num, "method": e.method, "host": e.host, "path": e.path,
                    "status_code": e.status_code, "source": e.source, "task_id": e.task_id,
                    "failure_stage": e.failure_stage, "created_at_ms": e.created_at_ms,
                    "attribution_basis": e.attribution_basis,
                    "verified": e.attribution_basis.is_verified_identity(),
                })).collect::<Vec<_>>(),
                "recent_requests_refused_by_scope": refused,
                "recent_requests_claimed_not_verified": claimed,
            }));
        }
        let seen = self.agent_seen.lock().unwrap();
        let last = tokens.iter().filter_map(|t| seen.get(&t.id)).max_by_key(|s| s.at_ms).cloned();
        serde_json::json!({ "name": name, "known": !tokens.is_empty(), "last_seen": last, "projects": per_project })
    }

    pub fn resolve_auth_token(
        &self,
        provided: Option<&str>,
    ) -> Result<AuthContext, (u16, &'static str, String)> {
        if let Some(raw) = provided.filter(|s| !s.is_empty()) {
            if let Some(ref root) = self.auth_token {
                if raw == root {
                    return Ok(AuthContext {
                        principal: "root-admin".into(),
                        role: ApiTokenRole::Admin,
                        allowed_projects: Vec::new(),
                        token_id: None,
                    });
                }
            }
            let digest = hash_token_sha256(raw);
            let tokens = self.load_api_tokens_raw();
            if let Some(rec) = tokens.into_iter().find(|t| t.token_sha256 == digest) {
                if rec.revoked {
                    return Err((
                        401,
                        "token_revoked",
                        format!("credential '{}' has been revoked", rec.id),
                    ));
                }
                if let Some(exp) = rec.expires_at_ms {
                    if now_ms() >= exp {
                        return Err((
                            401,
                            "token_expired",
                            format!("credential '{}' has expired", rec.id),
                        ));
                    }
                }
                return Ok(AuthContext {
                    principal: rec.principal,
                    role: rec.role,
                    allowed_projects: rec.project_ids,
                    token_id: Some(rec.id),
                });
            }
            return Err((
                401,
                "unauthorized",
                "missing or invalid bearer token".into(),
            ));
        }

        // No credential supplied: allow local dev mode only if neither a root token nor any
        // scoped tokens have been configured on this node.
        let has_scoped = !self.load_api_tokens_raw().is_empty();
        if self.auth_token.is_some() || has_scoped {
            Err((
                401,
                "unauthorized",
                "missing or invalid bearer token".into(),
            ))
        } else {
            Ok(AuthContext {
                principal: "local-dev".into(),
                role: ApiTokenRole::Admin,
                allowed_projects: Vec::new(),
                token_id: None,
            })
        }
    }

    pub fn list_listeners(&self) -> Vec<ListenerSpec> {
        let mut out = vec![ListenerSpec {
            id: "primary".to_string(),
            name: "Primary Proxy".to_string(),
            listen_addr: self.proxy_listen_addr.read().unwrap().clone(),
            invisible_mode: false,
            redirect_host: None,
            redirect_port: None,
            redirect_tls: None,
        }];
        if let Ok(map) = self.extra_listeners.lock() {
            let mut extras: Vec<ListenerSpec> =
                map.values().map(|srv| srv.spec().clone()).collect();
            extras.sort_by(|a, b| a.id.cmp(&b.id));
            out.extend(extras);
        }
        out
    }

    pub async fn add_listener(&self, mut spec: ListenerSpec) -> Result<ListenerSpec, String> {
        if spec.id.trim().is_empty() {
            spec.id = new_id();
        }
        if spec.id == "primary" {
            return Err("listener id 'primary' is reserved".to_string());
        }
        if spec.name.trim().is_empty() {
            spec.name = format!("Listener {}", spec.listen_addr);
        }
        let srv = ProxyServer::start_with_spec(spec, Arc::clone(&self.proxy_ctx))
            .await
            .map_err(|e| format!("failed to bind listener: {e}"))?;
        let active_spec = srv.spec().clone();
        let mut map = self.extra_listeners.lock().unwrap();
        if let Some(prev) = map.insert(active_spec.id.clone(), srv) {
            prev.shutdown();
        }
        drop(map);
        self.refresh_discovery_record();
        Ok(active_spec)
    }

    pub fn remove_listener(&self, id: &str) -> Result<(), String> {
        if id == "primary" {
            return Err("cannot remove primary listener".to_string());
        }
        let mut map = self.extra_listeners.lock().unwrap();
        match map.remove(id) {
            Some(srv) => {
                srv.shutdown();
                drop(map);
                self.refresh_discovery_record();
                Ok(())
            }
            None => Err(format!("listener '{id}' not found")),
        }
    }

    /// Proxy addresses an HTTP client can use, primary first; invisible-mode listeners
    /// redirect to a fixed target and are left out.
    fn discovery_proxy_addrs(&self) -> Vec<String> {
        self.list_listeners().into_iter()
            .filter(|spec| !spec.invisible_mode)
            .map(|spec| match spec.listen_addr.parse::<SocketAddr>() {
                Ok(addr) => spidertron_core::node_discovery::connectable_addr(addr).to_string(),
                Err(_) => spec.listen_addr,
            })
            .collect()
    }

    fn publish_discovery_record(&self, discovery: &DiscoveryConfig, api_addr: SocketAddr) {
        let record = NodeRecord {
            format: spidertron_core::node_discovery::RECORD_FORMAT,
            instance_id: self.instance_id.clone(),
            pid: std::process::id(),
            kind: discovery.kind,
            version: spidertron_core::build_info::VERSION.to_string(),
            started_at_ms: now_ms(),
            api_url: spidertron_core::node_discovery::api_url_for(api_addr),
            proxy_addrs: self.discovery_proxy_addrs(),
        };
        match spidertron_core::node_discovery::write_record(&discovery.dir, &record) {
            Ok(path) => {
                info!("published local discovery record {}", path.display());
                *self.discovery_record.lock().unwrap() = Some((path, record));
            }
            // Discovery is a convenience; the node works without it.
            Err(err) => warn!("could not write the local discovery record in {}: {err}", discovery.dir.display()),
        }
    }

    /// Rewrites the record after the proxy listeners change.
    fn refresh_discovery_record(&self) {
        let proxy_addrs = self.discovery_proxy_addrs();
        let mut guard = self.discovery_record.lock().unwrap();
        if let Some((path, record)) = guard.as_mut() {
            record.proxy_addrs = proxy_addrs;
            let dir = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            if let Err(err) = spidertron_core::node_discovery::write_record(&dir, record) {
                warn!("could not update the local discovery record: {err}");
            }
        }
    }

    /// The published discovery record, if any.
    pub fn discovery_record(&self) -> Option<(PathBuf, NodeRecord)> {
        self.discovery_record.lock().unwrap().clone()
    }

    /// Removes the record on a clean shutdown.
    pub fn withdraw_discovery_record(&self) {
        if let Some((path, _)) = self.discovery_record.lock().unwrap().take() {
            spidertron_core::node_discovery::remove_record(&path);
        }
    }

    pub fn shutdown_extra_listeners(&self) {
        if let Ok(mut map) = self.extra_listeners.lock() {
            for (_, srv) in map.drain() {
                srv.shutdown();
            }
        }
    }
    pub fn update_snapshot(&self) -> UpdateStatusSnapshot {
        self.update_status.read().unwrap().clone()
    }

    pub fn set_restart_hook<F>(&self, hook: F)
    where
        F: Fn() -> Result<(), String> + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.restart_hook.write() {
            *guard = Some(Arc::new(hook));
        }
    }

    pub fn trigger_restart(&self) -> Result<(), String> {
        let hook = self
            .restart_hook
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(Arc::clone));
        match hook {
            Some(h) => h(),
            None => Err(
                "Process restart is not configured for this node instance; restart manually."
                    .into(),
            ),
        }
    }

    pub async fn run_update_check(self: &Arc<Self>) -> UpdateStatusSnapshot {
        let _guard = self.update_mutex.lock().await;
        let Some(target) = self.update_target_exe.clone() else {
            let mut st = self.update_status.write().unwrap();
            st.phase = UpdatePhase::Error;
            st.message = "Unable to locate current executable path for update check.".into();
            st.last_checked_ms = Some(now_ms());
            return st.clone();
        };

        {
            let mut st = self.update_status.write().unwrap();
            st.phase = UpdatePhase::Checking;
            st.received_bytes = 0;
            st.total_bytes = None;
            st.message = "Checking GitHub releases...".into();
        }

        let res = tokio::task::spawn_blocking(move || updater::check_for_updates(&target)).await;
        let mut st = self.update_status.write().unwrap();
        st.last_checked_ms = Some(now_ms());
        st.received_bytes = 0;
        st.total_bytes = None;
        match res {
            Ok(Ok(CheckOutcome::UpToDate { current_version })) => {
                st.phase = UpdatePhase::UpToDate;
                st.latest_version = Some(current_version.clone());
                st.message = format!("Spidertron {current_version} is up to date.");
            }
            Ok(Ok(CheckOutcome::UpdateAvailable {
                current_version,
                latest_version,
                ..
            })) => {
                st.phase = UpdatePhase::UpdateAvailable;
                st.latest_version = Some(latest_version.clone());
                st.message = format!(
                    "Update available: v{latest_version} (running v{current_version})."
                );
            }
            Ok(Ok(CheckOutcome::AlreadyInstalledPendingRestart {
                running_version,
                installed_version,
            })) => {
                st.phase = UpdatePhase::InstalledRestartRequired;
                st.latest_version = Some(installed_version.clone());
                st.installed_version = Some(installed_version.clone());
                st.message = format!(
                    "Installed v{installed_version} on disk (running v{running_version}). Restart Spidertron to use the new build."
                );
            }
            Ok(Err(err)) => {
                st.phase = UpdatePhase::Error;
                st.message = err;
            }
            Err(join_err) => {
                st.phase = UpdatePhase::Error;
                st.message = format!("Update check worker failed: {join_err}");
            }
        }
        let snap = st.clone();
        drop(st);
        let _ = self
            .proxy_ctx
            .events
            .send(NodeEvent::UpdateStatusChanged(snap.clone()));
        snap
    }

    pub async fn run_update_apply(self: &Arc<Self>) -> UpdateStatusSnapshot {
        let _guard = self.update_mutex.lock().await;
        let Some(target) = self.update_target_exe.clone() else {
            let mut st = self.update_status.write().unwrap();
            st.phase = UpdatePhase::Error;
            st.message = "Unable to locate current executable path for self-update.".into();
            st.last_checked_ms = Some(now_ms());
            return st.clone();
        };

        {
            let mut st = self.update_status.write().unwrap();
            st.phase = UpdatePhase::Checking;
            st.received_bytes = 0;
            st.total_bytes = None;
            st.message = "Checking GitHub releases...".into();
        }

        let rt_progress = Arc::clone(self);
        let res = tokio::task::spawn_blocking(move || {
            updater::apply_update_with_progress(&target, &mut |ev| {
                let mut st = rt_progress.update_status.write().unwrap();
                match ev {
                    UpdateEvent::Status(msg) => {
                        if msg.starts_with("Verifying") {
                            st.phase = UpdatePhase::Verifying;
                        } else if msg.starts_with("Downloading") {
                            st.phase = UpdatePhase::Downloading;
                        } else {
                            st.phase = UpdatePhase::Checking;
                        }
                        st.message = msg.to_string();
                    }
                    UpdateEvent::Download { received, total } => {
                        st.phase = UpdatePhase::Downloading;
                        st.received_bytes = received;
                        st.total_bytes = total;
                    }
                }
            })
        })
        .await;

        let mut st = self.update_status.write().unwrap();
        st.last_checked_ms = Some(now_ms());
        st.received_bytes = 0;
        st.total_bytes = None;
        match res {
            Ok(Ok(ApplyOutcome::UpToDate { current_version })) => {
                st.phase = UpdatePhase::UpToDate;
                st.latest_version = Some(current_version.clone());
                st.message = format!("Spidertron {current_version} is up to date.");
            }
            Ok(Ok(ApplyOutcome::Installed {
                previous_version,
                installed_version,
            })) => {
                st.phase = UpdatePhase::InstalledRestartRequired;
                st.latest_version = Some(installed_version.clone());
                st.installed_version = Some(installed_version.clone());
                st.message = format!(
                    "Installed v{installed_version} (was v{previous_version}). Restart Spidertron to use the new build."
                );
            }
            Ok(Ok(ApplyOutcome::AlreadyInstalledPendingRestart {
                running_version,
                installed_version,
            })) => {
                st.phase = UpdatePhase::InstalledRestartRequired;
                st.latest_version = Some(installed_version.clone());
                st.installed_version = Some(installed_version.clone());
                st.message = format!(
                    "Installed v{installed_version} on disk (running v{running_version}). Restart Spidertron to use the new build."
                );
            }
            Ok(Err(err)) => {
                st.phase = UpdatePhase::Error;
                st.message = err;
            }
            Err(join_err) => {
                st.phase = UpdatePhase::Error;
                st.message = format!("Update installer worker failed: {join_err}");
            }
        }
        let snap = st.clone();
        drop(st);
        let _ = self
            .proxy_ctx
            .events
            .send(NodeEvent::UpdateStatusChanged(snap.clone()));
        snap
    }

    pub fn record_action(
        &self,
        project_id: &str,
        attribution: &ActorAttribution,
        action_type: &str,
        target_type: &str,
        target_id: &str,
        summary: impl Into<String>,
        mut details: serde_json::Value,
    ) {
        // The ledger row has no basis column; the details carry it, next to the principal.
        if let Some(obj) = details.as_object_mut() {
            obj.insert("attribution_basis".into(), serde_json::json!(attribution.basis.as_str()));
        }
        if let Some(auth) = current_auth_context() {
            if let Some(obj) = details.as_object_mut() {
                obj.insert(
                    "authenticated_principal".into(),
                    serde_json::json!(auth.principal),
                );
                obj.insert(
                    "authenticated_role".into(),
                    serde_json::json!(auth.role.as_str()),
                );
                if let Some(tid) = auth.token_id {
                    obj.insert("authenticated_token_id".into(), serde_json::json!(tid));
                }
            }
        }
        let action = ActionRecord {
            id: new_id(),
            project_id: project_id.to_string(),
            actor_name: attribution.actor_name.clone(),
            actor_kind: attribution.actor_kind.clone(),
            action_type: action_type.to_string(),
            task_id: attribution.task_id.clone(),
            target_type: target_type.to_string(),
            target_id: target_id.to_string(),
            summary: summary.into(),
            details,
            created_at_ms: now_ms(),
        };
        if let Ok(saved) = self.store.record_action(&action) {
            let _ = self.proxy_ctx.events.send(NodeEvent::ActionRecorded(saved));
            self.event_log.sync_from_raw();
        }
    }
}

pub struct RunningNode {
    pub runtime: Arc<NodeRuntime>,
    pub api_addr: SocketAddr,
    pub proxy_addr: SocketAddr,
    proxy_server: Option<ProxyServer>,
    api_shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    updater_task: Option<AbortHandle>,
    event_sync_task: Option<AbortHandle>,
    browser_reaper: Option<AbortHandle>,
}

impl RunningNode {
    pub async fn start(config: NodeConfig) -> anyhow::Result<Self> {
        let store: Arc<dyn ProjectStore> = if let Some(ref url) = config.database_url {
            open_store(&StorageConfig::Postgres {
                database_url: url.clone(),
            })?
        } else {
            match &config.db_path {
                Some(path) => open_store(&StorageConfig::sqlite(path.clone()))?,
                None => Arc::new(SqliteStore::open_in_memory()?),
            }
        };

        let identity = NodeIdentity::load_or_create(store.as_ref())
            .map_err(|e| anyhow::anyhow!("node identity error: {e}"))?;
        let ca = Arc::new(
            CertificateAuthority::load_or_create(store.as_ref())
                .map_err(|e| anyhow::anyhow!("CA init error: {e}"))?,
        );

        let default_project = match store.get_project_by_name(&config.default_project_name)? {
            Some(p) => p,
            None => store.create_project(
                &config.default_project_name,
                "Default local Spidertron project",
                "spidertrond",
            )?,
        };

        let (events, _) = broadcast::channel::<NodeEvent>(1024);
        let event_log = Arc::new(SequencedEventLog::new(&events, 2048));
        let mut notify_rx = events.subscribe();
        let event_log_bg = Arc::clone(&event_log);
        let event_sync_task = Some(
            tokio::spawn(async move {
                loop {
                    match notify_rx.recv().await {
                        Ok(_) => event_log_bg.sync_from_raw(),
                        Err(broadcast::error::RecvError::Lagged(_)) => event_log_bg.sync_from_raw(),
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            })
            .abort_handle(),
        );
        let intercept = Arc::new(InterceptController::new(events.clone()));
        let proxy_ctx = Arc::new(ProxyContext {
            store: Arc::clone(&store),
            ca,
            intercept,
            events,
            ws_registry: Arc::new(WsActiveRegistry::default()),
            active_project_id: RwLock::new(default_project.id.clone()),
            active_task_id: RwLock::new(None),
            default_actor_name: RwLock::new(UNATTRIBUTED_ACTOR.into()),
            upstream_proxy: RwLock::new(config.upstream_proxy.clone()),
            wire_limits: RwLock::new(WireReadLimits::default()),
            credential_resolver: RwLock::new(None),
        });

        // A paired agent can present its own credential as the proxy password, so its proxied
        // traffic carries its forced identity instead of being unattributed.
        proxy_ctx.set_credential_resolver(Some(paired_agent_proxy_resolver(Arc::clone(&store))));

        // Sync optional node-level fallback upstream proxy to store so Replay/Fuzz/Quickscan/Scanner
        // honor the exact same route contract as ProxyServer.
        let _ = store.set_meta(
            "node_fallback_upstream_proxy",
            config.upstream_proxy.as_deref().unwrap_or(""),
        );

        let proxy_server = ProxyServer::start(&config.proxy_addr, Arc::clone(&proxy_ctx)).await?;
        let proxy_addr = proxy_server.local_addr();

        let current_exe = std::env::current_exe().ok();
        let auto_update_enabled = current_exe
            .as_deref()
            .map(|p| updater::automatic_enabled(p, config.no_auto_update))
            .unwrap_or(false);

        let automate = Arc::new(AutomateRunner::new());
        let oast = Arc::new(OastManager::new());
        let quickscan = Arc::new(QuickScanRunner::with_oast(Arc::clone(&oast)));
        // Browser sessions left behind by a node that exited without closing them.
        let stale_profiles = spidertron_proxy::browser_sessions::cleanup_stale_session_profiles();
        if stale_profiles > 0 {
            warn!("removed {stale_profiles} browser session profile(s) left by an earlier node");
        }
        let browser = spidertron_proxy::browser_sessions::BrowserSessionManager::new(Arc::clone(&store), proxy_ctx.events.clone());
        let browser_reaper = Some(browser.spawn_reaper());

        // PAR-10 restart recovery: never label interrupted jobs as completed and never silently
        // re-dispatch state-changing work on startup.
        let recovered_fuzz = AutomateRunner::recover_interrupted_jobs(store.as_ref());
        let recovered_qs = quickscan.restore(Arc::clone(&store));
        if recovered_fuzz > 0 || recovered_qs > 0 {
            warn!(
                "recovered interrupted jobs after restart | fuzz={} | quickscan={}",
                recovered_fuzz, recovered_qs
            );
        }

        let runtime = Arc::new(NodeRuntime {
            store,
            proxy_ctx,
            event_log,
            idempotency: Mutex::new(IdempotencyCache::default()),
            automate,
            quickscan,
            oast,
            browser,
            identity,
            peer_status: PeerLayerStatus::default(),
            auth_token: config.auth_token.clone(),
            proxy_listen_addr: RwLock::new(proxy_addr.to_string()),
            extra_listeners: Mutex::new(HashMap::new()),
            update_status: RwLock::new(UpdateStatusSnapshot::initial(auto_update_enabled)),
            pairing: Mutex::new(PairingBook::default()),
            agent_seen: Mutex::new(HashMap::new()),
            update_target_exe: current_exe,
            instance_id: new_id(),
            discovery_record: Mutex::new(None),
            update_mutex: Arc::new(tokio::sync::Mutex::new(())),
            restart_hook: RwLock::new(None),
        });

        let updater_task = if auto_update_enabled {
            let rt_bg = Arc::clone(&runtime);
            let handle = tokio::spawn(async move {
                // Check shortly after launch, then once every 24 hours while running.
                tokio::time::sleep(Duration::from_secs(5)).await;
                loop {
                    let snap = rt_bg.run_update_apply().await;
                    if snap.phase == UpdatePhase::Error {
                        warn!("automatic update check failed: {}", snap.message);
                    } else if snap.phase == UpdatePhase::InstalledRestartRequired {
                        info!("automatic update ready: {}", snap.message);
                    }
                    tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
                }
            });
            Some(handle.abort_handle())
        } else {
            None
        };

        let app = build_router(Arc::clone(&runtime));
        let api_listener = TcpListener::bind(&config.api_addr).await?;
        let api_addr = api_listener.local_addr()?;
        let (api_shutdown, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        if let Some(discovery) = &config.discovery {
            runtime.publish_discovery_record(discovery, api_addr);
        }

        info!(
            "spidertrond ready | node_id={} | api=http://{} | proxy=http://{} | project={} | auto_update={}",
            runtime.identity.node_id, api_addr, proxy_addr, default_project.name, auto_update_enabled
        );

        tokio::spawn(async move {
            let server = axum::serve(api_listener, app.into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            });
            if let Err(err) = server.await {
                tracing::error!("control API server error: {err}");
            }
        });

        Ok(Self {
            runtime,
            api_addr,
            proxy_addr,
            proxy_server: Some(proxy_server),
            api_shutdown: Some(api_shutdown),
            updater_task,
            event_sync_task,
            browser_reaper,
        })
    }

    pub fn shutdown(mut self) {
        self.runtime.withdraw_discovery_record();
        // Crawl progress newer than its last checkpoint would otherwise be lost to recovery.
        self.runtime.quickscan.checkpoint_pending_reports();
        self.runtime.oast.stop_listener();
        if let Some(h) = self.browser_reaper.take() {
            h.abort();
        }
        self.runtime.browser.shutdown_all();
        self.runtime.shutdown_extra_listeners();
        if let Some(h) = self.event_sync_task.take() {
            h.abort();
        }
        if let Some(h) = self.updater_task.take() {
            h.abort();
        }
        if let Some(p) = self.proxy_server.take() {
            p.shutdown();
        }
        if let Some(tx) = self.api_shutdown.take() {
            let _ = tx.send(());
        }
    }
}
