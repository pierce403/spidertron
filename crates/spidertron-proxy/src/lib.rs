pub mod authz_matrix;
pub mod automate;
mod browser_crawl;
pub mod browser_sessions;
mod browser_state;
pub mod ca;
pub mod chain;
pub mod discovery;
pub mod events;
pub mod h2_transport;
pub mod intercept;
pub mod oast;
pub mod pools;
pub mod proxy;
pub mod quickscan;
pub mod replay;
pub mod replay_groups;
pub mod scanner;
mod scanner_json;
pub mod scanner_registry;
mod scanner_path_traversal;
mod scanner_cors;
mod scanner_command;
mod scanner_numeric_sql;
mod scanner_ssrf;
mod scanner_time_sql;
mod scanner_host;
mod scanner_extension_filter;
mod agent_scope;
pub use agent_scope::{
    agent_scope_enforced, agent_scope_enforced_projects, agent_scope_violation,
    set_agent_scope_enforced, AGENT_SCOPE_STAGE,
};
mod scanner_dispatch;
mod scanner_redirect;
pub mod scanner_sql_union;
mod scanner_ssti;
pub mod sessions;
pub mod transport;
pub mod wire;
pub mod ws_replay;

pub use authz_matrix::{
    load_authz_matrices, run_authz_matrix, save_authz_matrices, AuthzEndpointRow,
    AuthzIdentityColumn, AuthzMatrixCell, AuthzMatrixRunResult, AuthzMatrixSpec, ExpectedAccess,
};
pub use automate::{AutomateRunner, FuzzCheckpoint, StartFuzzRequest};
pub use browser_state::{BrowserCoverageGraph, BrowserCoverageState, BrowserCoverageTransition};
pub use ca::{CaInfo, CertificateAuthority};
pub use discovery::{
    run_content_discovery, ContentDiscoveryReport, ContentDiscoveryRequest, DiscoveredActiveItem,
};
pub use events::NodeEvent;
pub use intercept::{InterceptController, InterceptDecision, InterceptKind, PendingInterceptView};
pub use oast::{OastInteractionRecord, OastManager, OastStatus, OastTokenRecord};
pub use pools::{
    global_pool_manager, load_project_pools, save_project_pools, DelayStrategy, PoolBlockReason,
    PoolOutcomeAction, PoolStats, ResourcePoolConfig, ResourcePoolManager,
};
pub use proxy::{
    redact_proxy_credentials, ProxyConfig, ProxyContext, ProxyCredentialIdentity, ProxyCredentialResolver, ProxyServer,
    WsActiveRegistry,
};
pub use quickscan::{AuditLevel, CrawlEngine, QuickScanJobRecord, QuickScanMode, QuickScanOperation, QuickScanRunner, SelectedAuditTarget, StartQuickScanRequest, StartSelectedAuditRequest};
pub use replay::{
    send_raw_request, send_raw_request_with_limits, ReplayRequestParams, ReplaySendOutcome,
};
pub use replay_groups::{
    execute_replay_group, load_replay_collections, save_replay_collections,
};
pub use scanner::{
    run_active_scan, run_passive_checks, run_passive_checks_with_dedup, ActiveScanRequest,
    ActiveScanSummary,
};
pub use scanner_sql_union::{run_sql_union_confirmation, SqlUnionReport, SqlUnionRequest, SqlUnionSchema, SqlUnionStatus, SqlUnionTable, SQL_UNION_CHECK_ID};
pub use scanner_registry::{
    active_check_catalog, ActiveCheckCatalog, ActiveCheckCoverage, ActiveCheckDescriptor,
    CheckCoverageStatus, ACTIVE_CHECK_REGISTRY_VERSION,
};
pub use sessions::{
    captured_jwt_key, global_session_coordinator, load_session_workspace, save_captured_jwt_key,
    save_session_workspace_preserving_secrets, save_session_workspace_raw, CAPTURED_JWT_KEY_ENV_ID,
};
pub use transport::{
    connect_target, connect_target_tcp, load_project_routing_config, save_project_routing_config,
    ConnectedTarget, TargetEndpoint, TransportError,
};
pub use wire::{WireCompleteness, WireMessageRead, WireReadLimits};
pub use ws_replay::{
    load_ws_conversations, replay_ws_conversation, save_ws_conversations, WsConversation,
    WsConversationStep, WsReplayResult,
};
