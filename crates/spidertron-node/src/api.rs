use crate::runtime::{
    event_allowed_for_auth, EventBatchResponse, NodeRuntime, ACTIVE_AUTH_CONTEXT,
};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{
    new_id, now_ms, ActorAttribution, ActorKind, AttributionBasis, ScanArtifactEnvelope, TrafficSource,
};
use spidertron_core::auth::{
    authorize_request, check_api_version, hash_token_sha256, ApiTokenPublicView, ApiTokenRole,
    AuthContext, CONTROL_API_VERSION,
};
use spidertron_core::codec::{
    apply_pipeline, reencode_layers, smart_decode, CodecOp, DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES,
};
use spidertron_core::comparer::{compare_messages, CompareResult, DiffMode, MaskConfig};
use spidertron_core::crawl::CrawlUrl;
use spidertron_core::curl::{parse_curl_command, to_curl_command};
use spidertron_core::discovery::{
    extract_passive_surface, find_resource_references, DiscoveryExchangeInput,
};
use spidertron_core::fuzzer::AttackMode;
use spidertron_core::http::{find_header_end, inspected_body_view_bounded, DEFAULT_MAX_DECODED_BYTES};
use spidertron_core::httpql::{
    parse_httpql, CapturePolicy, HttpExchangeView, SavedQueryPreset, WsFrameView,
    HTTPQL_FIELDS, HTTPQL_GRAMMAR_VERSION,
};
use spidertron_core::inspector::{
    apply_span_edit, inspect_http_message, InspectedMessage, SpanEditRequest,
};
use spidertron_core::jwt_forge::{self, ForgeRequest, JwtEdit, JwtPart, SignMode};
use spidertron_core::interchange::{
    export_burp_xml, export_har_1_2, import_burp_xml, import_har_1_2, parsed_headers_or_empty,
    redact_raw_http_bytes, ArchiveExchangeItem, ArchiveFindingItem, ArchivePayload,
    ArchivePendingJobDisposition, ArchiveReplaySessionItem, ArchiveTaskItem, ArchiveWsFrameItem,
    InterchangeExchange, SpidertronArchive, DEFAULT_MAX_ARCHIVE_BYTES,
};
use spidertron_core::payloads::{
    preview_workload, FuzzExtractColumn, FuzzWorkloadPreview, PayloadSetSpec,
};
use spidertron_core::replay_groups::{ReplayCollection, ReplayGroupRunResult};
use spidertron_core::reporting::owasp::{HeaderObservations, OwaspEvidence};
use spidertron_core::reporting::{
    build_evidence_snapshot, bundle_fingerprint, redact_text, render_report, FindingCollection,
    PageLimitStop, RedactionPolicy, ReportBundle, ReportFindingItem, ReportFormat, ScanCoverage, REPORT_SCHEMA_VERSION,
};
use spidertron_core::rewrite::{RewriteDirection, RewriteRule, RewriteTarget};
use spidertron_core::routing::{ListenerSpec, ProtocolOverride, RoutingConfig};
use spidertron_core::scope::{ScopeRule, ScopeRuleType};
use spidertron_core::sequencer::{
    analyze_tokens, inspect_jwt, inspect_saml, JwtInspection, SamlInspection, SequencerReport,
    TokenDecodeMode,
};
use spidertron_core::sessions::{extract_token_from_response, CookieJar, SessionWorkspace, TokenExtractor};
use spidertron_core::sitemap::{
    path_matches_prefix, SiteMapBuilder, SiteMapExchangeInput, SiteMapFindingInput, SiteMapNode, SiteMapOptions, SiteMapTree,
};
use spidertron_core::specs::{
    import_graphql_introspection_json, import_openapi_json, import_postman_collection_json,
    spec_import_support_matrix, SPEC_MATRIX_VERSION,
};
use spidertron_core::workflows::{
    execute_workflow, list_response_rewrite_presets, preview_response_rewrite_preset,
    validate_workflow, WorkflowDefinition, WorkflowRunResult,
};
use spidertron_core::ws::{
    reassemble_ws_messages, WsDirection, WsFrameInput, DEFAULT_MAX_WS_DECOMPRESSED_BYTES,
    DEFAULT_MAX_WS_MESSAGE_BYTES,
};
use spidertron_proxy::automate::load_fuzz_checkpoint;
use spidertron_proxy::chain::{execute_chain, validate_rpc_url, ChainCommand, ChainRequest};
use spidertron_proxy::proxy::InjectedWsFrame;
use spidertron_proxy::{
    execute_replay_group, global_pool_manager, load_authz_matrices, load_project_pools,
    load_project_routing_config, load_replay_collections, load_session_workspace,
    load_ws_conversations, replay_ws_conversation, run_active_scan, run_authz_matrix,
    run_content_discovery, save_authz_matrices, save_project_pools, save_project_routing_config,
    save_replay_collections, save_session_workspace_preserving_secrets, save_ws_conversations,
    send_raw_request, ActiveScanRequest, AuditLevel, CrawlEngine, AuthzMatrixRunResult, AuthzMatrixSpec, CaInfo,
    ContentDiscoveryReport, ContentDiscoveryRequest, FuzzCheckpoint, PoolStats, QuickScanJobRecord,
    QuickScanMode, QuickScanOperation, ReplayRequestParams, ResourcePoolConfig, SelectedAuditTarget, StartFuzzRequest,
    StartQuickScanRequest, StartSelectedAuditRequest,
    WsConversation, WsReplayResult, captured_jwt_key, save_captured_jwt_key,
};
use spidertron_store::{
    ActionFilter, ExchangeFilter, FindingRecord, ReplayEntry, ReplaySession, TaskRecord,
};
use std::collections::HashSet;
use std::sync::Arc;
use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer};

pub(crate) type ApiErr = (StatusCode, Json<serde_json::Value>);

fn err_resp(status: StatusCode, msg: impl Into<String>) -> ApiErr {
    let code = match status {
        StatusCode::BAD_REQUEST => "bad_request",
        StatusCode::UNAUTHORIZED => "unauthorized",
        StatusCode::FORBIDDEN => "forbidden",
        StatusCode::NOT_FOUND => "not_found",
        StatusCode::CONFLICT => "conflict",
        StatusCode::UPGRADE_REQUIRED => "api_version_mismatch",
        _ => "internal_error",
    };
    typed_err(status, code, msg)
}

pub(crate) fn typed_err(status: StatusCode, code: &'static str, msg: impl Into<String>) -> ApiErr {
    (
        status,
        Json(serde_json::json!({ "code": code, "error": msg.into() })),
    )
}

fn idempotency_cache_key(
    headers: &HeaderMap,
    auth: &AuthContext,
    project_id: &str,
    action: &str,
) -> Option<String> {
    let raw = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some(format!("{}:{}:{}:{}", auth.principal, project_id, action, raw))
}

pub fn build_router(runtime: Arc<NodeRuntime>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::mirror_request())
        .allow_methods(AllowMethods::mirror_request())
        .allow_headers(AllowHeaders::mirror_request());

    let authed_routes = Router::new()
        .route("/api/status", get(get_status))
        .route("/api/update", get(get_update_status))
        .route("/api/update/check", post(trigger_update_check))
        .route("/api/update/apply", post(trigger_update_apply))
        .route("/api/update/restart", post(trigger_update_restart))
        .route("/api/ca.pem", get(get_ca_pem))
        .route("/api/ca.der", get(get_ca_der))
        .route("/api/ca/info", get(get_ca_info))
        .route("/api/ca/import", post(import_ca_pem))
        .route("/api/ca/rotate", post(rotate_ca))
        .route("/api/listeners", get(list_listeners).post(add_listener))
        .route("/api/listeners/{lid}", delete(delete_listener))
        // Scoped Revocable Credentials (PAR-28)
        .route("/api/tokens", get(list_api_tokens).post(create_api_token))
        .route("/api/tokens/{tid}/revoke", post(revoke_api_token))
        .route("/api/pairing", get(pairing_overview))
        .route("/api/pairing/policy", put(pairing_set_policy))
        .route("/api/pairing/requests/{rid}/approve", post(pairing_approve))
        .route("/api/pairing/requests/{rid}/reject", post(pairing_reject))
        .route("/api/agents", get(agents_overview).post(agents_create_credential))
        .route("/api/agents/scope", put(agents_set_scope))
        .route("/api/agents/{name}/activity", get(agent_activity))
        .route("/api/agents/{tid}/projects/{pid}/remove", post(agent_remove_project))
        // Sequenced Event Cursors & Live WebSocket Stream (PAR-28)
        .route("/api/events", get(list_events_since))
        .route("/api/ws", get(ws_events))
        // Projects
        .route("/api/projects", get(list_projects).post(create_project))
        .route("/api/projects/active", post(set_active_project))
        // Tasks
        .route("/api/projects/{pid}/tasks", get(list_tasks).post(create_task))
        .route("/api/projects/{pid}/tasks/{tid}", patch(update_task))
        .route("/api/tasks/active", post(set_active_task))
        // Named Actions / Attribution Audit Ledger
        .route("/api/projects/{pid}/actions", get(list_actions))
        .route("/api/projects/{pid}/chain/read", post(chain_read))
        .route("/api/projects/{pid}/chain/send", post(chain_send))
        // Exchanges / History
        .route("/api/projects/{pid}/exchanges", get(list_exchanges))
        .route("/api/projects/{pid}/sitemap", get(get_site_map))
        .route("/api/projects/{pid}/sitemap/reports", get(list_site_map_reports))
        .route("/api/projects/{pid}/sitemap/audit", post(start_site_map_audit))
        .route("/api/projects/{pid}/sitemap/crawl", post(start_site_map_crawl))
        .route(
            "/api/projects/{pid}/sitemap/artifact",
            get(export_site_map_artifact),
        )
        .route(
            "/api/projects/{pid}/exchanges/{eid}",
            get(get_exchange).patch(annotate_exchange),
        )
        .route(
            "/api/projects/{pid}/exchanges/{eid}/artifact",
            get(export_exchange_artifact),
        )
        // Server-sent events in a captured response (C5)
        .route("/api/projects/{pid}/exchanges/{eid}/sse", get(exchange_sse_handler))
        // WebSockets (PAR-19)
        .route(
            "/api/projects/{pid}/exchanges/{eid}/ws-frames",
            get(list_ws_frames),
        )
        .route(
            "/api/projects/{pid}/exchanges/{eid}/ws-messages",
            get(list_ws_messages),
        )
        .route(
            "/api/projects/{pid}/exchanges/{eid}/ws-inject",
            post(inject_ws_frame),
        )
        .route(
            "/api/projects/{pid}/ws-conversations",
            get(list_ws_conversations_handler).post(upsert_ws_conversation_handler),
        )
        .route(
            "/api/projects/{pid}/ws-conversations/{cid}",
            delete(delete_ws_conversation_handler),
        )
        .route(
            "/api/projects/{pid}/ws-conversations/{cid}/replay",
            post(replay_ws_conversation_handler),
        )
        // Intercept
        .route("/api/intercept", get(get_intercept_config))
        .route("/api/intercept/config", post(set_intercept_config))
        .route("/api/projects/{pid}/intercept", get(list_pending_intercept))
        .route(
            "/api/projects/{pid}/intercept/{id}/forward",
            post(forward_intercept),
        )
        .route(
            "/api/projects/{pid}/intercept/{id}/drop",
            post(drop_intercept),
        )
        // Replay (Repeater)
        .route(
            "/api/projects/{pid}/replay",
            get(list_replay_sessions).post(create_replay_session),
        )
        .route("/api/projects/{pid}/replay/oneshot", post(replay_oneshot))
        .route("/api/projects/{pid}/replay/jwt", post(replay_captured_jwt))
        .route("/api/projects/{pid}/replay/jwt/keys/import", post(import_captured_jwt_key))
        .route(
            "/api/projects/{pid}/replay/{sid}",
            put(update_replay_session).delete(delete_replay_session),
        )
        .route("/api/projects/{pid}/replay/{sid}/send", post(send_replay_session))
        .route(
            "/api/projects/{pid}/replay/{sid}/entries",
            get(list_replay_entries),
        )
        // Replay Collections, Sequences, Sync Race Groups & cURL Interchange (PAR-07)
        .route("/api/replay/curl/import", post(curl_import_handler))
        .route("/api/replay/curl/export", post(curl_export_handler))
        .route(
            "/api/projects/{pid}/replay-groups",
            get(list_replay_groups).post(upsert_replay_group),
        )
        .route(
            "/api/projects/{pid}/replay-groups/{gid}",
            delete(delete_replay_group),
        )
        .route(
            "/api/projects/{pid}/replay-groups/{gid}/run",
            post(run_replay_group),
        )
        // Scope & Match/Replace
        .route(
            "/api/projects/{pid}/scope",
            get(list_scope_rules).post(upsert_scope_rule),
        )
        .route("/api/projects/{pid}/scope/{rid}", delete(delete_scope_rule))
        .route(
            "/api/projects/{pid}/rewrites",
            get(list_rewrite_rules).post(upsert_rewrite_rule),
        )
        .route(
            "/api/projects/{pid}/rewrites/{rid}",
            delete(delete_rewrite_rule),
        )
        // Routing, DNS, Pass-Through, TLS Trust & mTLS Profiles (PAR-02)
        .route(
            "/api/projects/{pid}/routing",
            get(get_routing_config).put(put_routing_config),
        )
        // Sessions, Cookie Jars, Environments, Secrets & Auth Workflows (PAR-08)
        .route(
            "/api/projects/{pid}/sessions/workspace",
            get(get_session_workspace).put(put_session_workspace),
        )
        // Shared Resource Pools & Budgets (PAR-10)
        .route(
            "/api/projects/{pid}/pools",
            get(get_resource_pools).put(put_resource_pools),
        )
        .route("/api/projects/{pid}/pools/stats", get(get_resource_pool_stats))
        // HTTPQL Query Language, Saved Presets & Capture Policy (PAR-04)
        .route("/api/query/catalog", get(httpql_catalog_handler))
        .route("/api/query/validate", post(httpql_validate_handler))
        .route("/api/projects/{pid}/query/eval", post(httpql_eval_handler))
        .route(
            "/api/projects/{pid}/queries",
            get(list_saved_queries).post(save_query_preset),
        )
        .route("/api/projects/{pid}/queries/{qid}", delete(delete_saved_query))
        .route(
            "/api/projects/{pid}/capture",
            get(get_capture_policy).put(put_capture_policy),
        )
        // Decoder, Inspector & Comparer Workbench (PAR-05)
        .route("/api/decoder/apply", post(apply_decoder))
        .route("/api/decoder/smart-decode", post(smart_decode_handler))
        .route("/api/decoder/reencode", post(reencode_handler))
        .route("/api/inspector/parse", post(inspector_parse_handler))
        .route("/api/inspector/edit", post(inspector_edit_handler))
        .route("/api/compare", post(compare_handler))
        // Token Sequencer & JWT/SAML Inspectors (PAR-21)
        .route("/api/tools/sequencer/analyze", post(sequencer_analyze_handler))
        .route(
            "/api/projects/{pid}/tools/sequencer/collect",
            post(sequencer_collect_handler),
        )
        .route("/api/tools/jwt/inspect", post(jwt_inspect_handler))
        .route("/api/tools/saml/inspect", post(saml_inspect_handler))
        // Offline binary artifact analysis (R4)
        .route(
            "/api/projects/{pid}/artifacts/inspect",
            post(artifact_inspect_handler)
                .layer(axum::extract::DefaultBodyLimit::max(ARTIFACT_MAX_REQUEST_BYTES))
                .layer(middleware::from_fn(reject_oversized_artifact_request)),
        )
        // Byte-exact upload payload builders (C4); no network, no project state
        .route(
            "/api/tools/build/multipart",
            post(build_multipart_handler)
                .layer(axum::extract::DefaultBodyLimit::max(ARTIFACT_MAX_REQUEST_BYTES))
                .layer(middleware::from_fn(reject_oversized_artifact_request)),
        )
        .route(
            "/api/tools/build/archive",
            post(build_archive_handler)
                .layer(axum::extract::DefaultBodyLimit::max(ARTIFACT_MAX_REQUEST_BYTES))
                .layer(middleware::from_fn(reject_oversized_artifact_request)),
        )
        // Automate / Fuzzer
        .route("/api/fuzz/preview", post(fuzz_preview_handler))
        .route("/api/projects/{pid}/fuzz", get(list_fuzz_jobs).post(start_fuzz_job))
        .route("/api/projects/{pid}/fuzz/{jid}/results", get(list_fuzz_results))
        .route("/api/projects/{pid}/fuzz/{jid}/analysis", get(get_fuzz_analysis))
        .route(
            "/api/projects/{pid}/fuzz/{jid}/checkpoint",
            get(get_fuzz_checkpoint_handler),
        )
        .route("/api/projects/{pid}/fuzz/{jid}/pause", post(pause_fuzz_job))
        .route("/api/projects/{pid}/fuzz/{jid}/resume", post(resume_fuzz_job))
        .route(
            "/api/projects/{pid}/fuzz/{jid}/resume-interrupted",
            post(resume_interrupted_fuzz_job),
        )
        .route("/api/projects/{pid}/fuzz/{jid}/pool", post(reassign_fuzz_job_pool))
        .route("/api/projects/{pid}/fuzz/{jid}/cancel", post(cancel_fuzz_job))
        // Scanner, Findings, Evidence Collections & Multi-Format Reports (PAR-22)
        .route(
            "/api/projects/{pid}/findings",
            get(list_findings).post(create_manual_finding),
        )
        .route("/api/projects/{pid}/findings/agent", get(list_agent_findings))
        .route("/api/projects/{pid}/surface/agent", get(agent_surface_handler))
        .route(
            "/api/projects/{pid}/findings/collections",
            get(list_finding_collections).post(upsert_finding_collection),
        )
        .route(
            "/api/projects/{pid}/findings/collections/{cid}",
            delete(delete_finding_collection),
        )
        .route("/api/projects/{pid}/findings/{fid}", patch(update_finding_status))
        .route("/api/projects/{pid}/reports/export", post(export_report_handler))
        .route("/api/projects/{pid}/quickscan/{jid}/reports/export", post(export_scan_report_handler))
        .route("/api/projects/{pid}/quickscan/{jid}/owasp-evidence", get(scan_owasp_evidence_handler))
        .route("/api/projects/{pid}/quickscan/{jid}/pages/{depth}", get(list_crawl_depth_pages))
        // Project Portability, Versioned Archives, HAR 1.2 & Burp XML Interchange (PAR-26)
        .route("/api/projects/{pid}/archive/export", post(export_project_archive))
        .route("/api/archive/import", post(import_project_archive))
        .route("/api/projects/{pid}/export/har", get(export_project_har))
        .route("/api/projects/{pid}/import/har", post(import_project_har))
        .route("/api/projects/{pid}/export/burp-xml", get(export_project_burp_xml))
        .route("/api/projects/{pid}/import/burp-xml", post(import_project_burp_xml))
        .route("/api/projects/{pid}/scan/active", post(trigger_active_scan))
        .route("/api/projects/{pid}/scan/sql-union", post(trigger_sql_union_confirmation))
        .route("/api/scanner/checks", get(get_scanner_checks))
        // Attack-Surface & Content/Parameter Discovery (PAR-20)
        .route("/api/projects/{pid}/discovery/summary", get(discovery_summary_handler))
        .route(
            "/api/projects/{pid}/discovery/references",
            get(discovery_references_handler),
        )
        .route("/api/projects/{pid}/discovery/probe", post(discovery_probe_handler))
        // Explicitly separated, credential-free public-source research (C1)
        .merge(crate::research::routes())
        // API Definitions & Structured Protocol Import (PAR-12)
        .route("/api/specs/matrix", get(spec_matrix_handler))
        .route("/api/projects/{pid}/specs/import", post(spec_import_handler))
        // Multi-Identity Authorization Matrices (PAR-16)
        .route(
            "/api/projects/{pid}/authz-matrices",
            get(list_authz_matrices_handler).post(upsert_authz_matrix_handler),
        )
        .route(
            "/api/projects/{pid}/authz-matrices/{mid}",
            delete(delete_authz_matrix_handler),
        )
        .route(
            "/api/projects/{pid}/authz-matrices/{mid}/run",
            post(run_authz_matrix_handler),
        )
        // Self-Hostable Local OAST Callback Correlator (PAR-18)
        .route("/api/oast/status", get(oast_status_handler))
        .route("/api/oast/start", post(oast_start_handler))
        .route("/api/oast/stop", post(oast_stop_handler))
        .route(
            "/api/projects/{pid}/oast/tokens",
            get(oast_list_tokens_handler).post(oast_generate_token_handler),
        )
        .route(
            "/api/projects/{pid}/oast/interactions",
            get(oast_list_interactions_handler),
        )
        // Declarative Workflows & Testable Response-Rewrite Presets (PAR-24)
        .route("/api/rewrite-presets", get(list_rewrite_presets_handler))
        .route(
            "/api/rewrite-presets/preview",
            post(preview_rewrite_preset_handler),
        )
        .route(
            "/api/projects/{pid}/workflows",
            get(list_workflows_handler).post(upsert_workflow_handler),
        )
        .route(
            "/api/projects/{pid}/workflows/{wid}",
            delete(delete_workflow_handler),
        )
        .route(
            "/api/projects/{pid}/workflows/{wid}/run",
            post(run_workflow_handler),
        )
        // Quickscan (auto-scope + crawl + basic checks)
        .route(
            "/api/projects/{pid}/quickscan",
            get(list_quickscans).post(start_quickscan),
        )
        .route("/api/projects/{pid}/quickscan/{jid}", get(get_quickscan))
        .route(
            "/api/projects/{pid}/quickscan/{jid}/cancel",
            post(cancel_quickscan),
        )
        // Interactive browser sessions and their virtual authenticators (R2, C2)
        .merge(crate::browser_api::routes())
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&runtime),
            auth_middleware,
        ));

    Router::new()
        .route("/api/health", get(health))
        // The only unauthenticated mutation: an agent without a credential asks to pair and
        // later collects its token with the secret it was given.
        .route("/api/pair/request", post(pair_request))
        .route("/api/pair/request/{rid}", get(pair_poll))
        .merge(authed_routes)
        .layer(cors)
        .with_state(runtime)
}

async fn health(State(rt): State<Arc<NodeRuntime>>) -> impl IntoResponse {
    // `instance_id` matches this node's local discovery record, so a client can confirm the
    // port belongs to that node before it sends a credential. It is random and not a secret.
    Json(serde_json::json!({
        "ok": true, "service": "spidertrond", "pairing": "/api/pair/request", "instance_id": rt.instance_id,
    }))
}

// --- Agent pairing ---

#[derive(Deserialize)]
struct PairRequestBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    role: Option<String>,
    /// Project names or ids; none means the node's active project.
    #[serde(default)]
    projects: Vec<String>,
}

fn pairing_error(error: spidertron_core::pairing::PairingError) -> ApiErr {
    use spidertron_core::pairing::PairingError as E;
    let text = error.to_string();
    match error {
        E::InvalidName(_) => typed_err(StatusCode::BAD_REQUEST, "invalid_agent_name", text),
        E::TooManyPending => typed_err(StatusCode::TOO_MANY_REQUESTS, "too_many_pairing_requests", text),
        // A wrong secret and an unknown id look the same from outside.
        E::NotFound | E::BadSecret => typed_err(StatusCode::NOT_FOUND, "pairing_not_found", "pairing request not found"),
        E::NotPending => typed_err(StatusCode::CONFLICT, "pairing_not_pending", text),
    }
}

fn pairing_agent_view(view: &spidertron_core::pairing::PairingRequestView) -> serde_json::Value {
    serde_json::json!({
        "request_id": view.id, "agent_name": view.agent_name, "pairing_code": view.pairing_code,
        "status": view.status, "requested_role": view.requested_role, "granted_role": view.granted_role,
        "project_ids": view.project_ids, "adds_to_existing_credential": view.existing_token_id.is_some(),
        "expires_at_ms": view.expires_at_ms, "poll_path": format!("/api/pair/request/{}", view.id),
    })
}

async fn pair_request(
    State(rt): State<Arc<NodeRuntime>>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<PairRequestBody>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    use spidertron_core::pairing::PairingError as E;
    let role = spidertron_core::pairing::parse_requested_role(body.role.as_deref())
        .map_err(|e| typed_err(StatusCode::BAD_REQUEST, "invalid_role", e))?;
    // This route is open, so a credential is read here: a paired agent that sends its own
    // token is asking for more projects on it.
    let existing = match headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ")).map(str::trim).filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let ctx = rt.resolve_auth_token(Some(raw))
                .map_err(|(status, code, msg)| typed_err(StatusCode::from_u16(status).unwrap_or(StatusCode::UNAUTHORIZED), code, msg))?;
            let token = ctx.token_id.as_deref().and_then(|id| rt.paired_agent_token(id));
            Some(token.ok_or_else(|| typed_err(StatusCode::BAD_REQUEST, "not_a_paired_agent",
                "only a credential obtained by pairing can ask for more projects"))?)
        }
        None => None,
    };
    let new = rt.pairing_request(&body.name, role, &body.projects, existing.as_ref(), Some(peer.ip().to_string()))
        .map_err(|text| {
            if text == E::TooManyPending.to_string() {
                typed_err(StatusCode::TOO_MANY_REQUESTS, "too_many_pairing_requests", text)
            } else if text.starts_with("unknown project") {
                typed_err(StatusCode::NOT_FOUND, "unknown_project", text)
            } else if text.contains("agent name") {
                typed_err(StatusCode::BAD_REQUEST, "invalid_agent_name", text)
            } else {
                typed_err(StatusCode::BAD_REQUEST, "invalid_pairing_request", text)
            }
        })?;
    let mut out = pairing_agent_view(&new.view);
    out["secret"] = serde_json::json!(new.secret);
    out["secret_header"] = serde_json::json!("X-Spidertron-Pairing-Secret");
    out["instructions"] = serde_json::json!(
        "Show pairing_code to the operator and ask them to approve the request with that code in Spidertron. \
         Then GET poll_path with the secret header until status is approved; the token is returned once.");
    Ok(Json(out))
}

async fn pair_poll(
    State(rt): State<Arc<NodeRuntime>>,
    Path(rid): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let secret = headers.get("x-spidertron-pairing-secret").and_then(|v| v.to_str().ok()).unwrap_or("").trim();
    let poll = rt.pairing_poll(&rid, secret).map_err(pairing_error)?;
    let mut out = pairing_agent_view(&poll.view);
    if let Some(token) = poll.token {
        out["token"] = serde_json::json!(token);
        out["token_id"] = serde_json::json!(poll.view.token_id);
    }
    out["collected"] = serde_json::json!(poll.view.collected);
    Ok(Json(out))
}

async fn pairing_overview(State(rt): State<Arc<NodeRuntime>>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "policy": rt.pairing_policy(), "requests": rt.pairing_list() }))
}

async fn pairing_set_policy(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
    Json(policy): Json<spidertron_core::pairing::PairingPolicy>,
) -> Result<Json<spidertron_core::pairing::PairingPolicy>, ApiErr> {
    rt.set_pairing_policy(&policy).map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let pid = rt.proxy_ctx.current_project_id();
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(&pid, &attr, "pairing.policy", "pairing", "policy",
        format!("Set agent pairing policy to {:?} (role {}, {})", policy.mode, policy.role.as_str(),
            policy.token_lifetime_secs.map(|secs| format!("{secs} s")).unwrap_or_else(|| "no expiry".into())),
        serde_json::json!({ "policy": policy }));
    Ok(Json(policy))
}

#[derive(Deserialize, Default)]
struct PairingApproveBody {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    expires_in_secs: Option<i64>,
}

fn pairing_decision_error(text: String) -> ApiErr {
    if text.contains("not found") {
        typed_err(StatusCode::NOT_FOUND, "pairing_not_found", text)
    } else if text.contains("no longer pending") {
        typed_err(StatusCode::CONFLICT, "pairing_not_pending", text)
    } else {
        err_resp(StatusCode::BAD_REQUEST, text)
    }
}

async fn pairing_approve(
    State(rt): State<Arc<NodeRuntime>>,
    Path(rid): Path<String>,
    body: Option<Json<PairingApproveBody>>,
) -> Result<Json<spidertron_core::pairing::PairingRequestView>, ApiErr> {
    let body = body.map(|Json(body)| body).unwrap_or_default();
    let role = match body.role.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(text) => Some(ApiTokenRole::parse(text).map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?),
        None => None,
    };
    rt.pairing_approve(&rid, "operator", role, body.expires_in_secs).map(Json).map_err(pairing_decision_error)
}

async fn pairing_reject(
    State(rt): State<Arc<NodeRuntime>>,
    Path(rid): Path<String>,
) -> Result<Json<spidertron_core::pairing::PairingRequestView>, ApiErr> {
    rt.pairing_reject(&rid, "operator").map(Json).map_err(pairing_decision_error)
}

async fn agents_overview(State(rt): State<Arc<NodeRuntime>>) -> Json<serde_json::Value> {
    Json(rt.agents_overview())
}

/// Default lifetime of an operator-made agent credential when the request names none.
const DEFAULT_AGENT_CREDENTIAL_SECS: i64 = 24 * 60 * 60;

#[derive(Deserialize)]
struct AgentCredentialBody {
    name: String,
    #[serde(default)]
    role: Option<String>,
    /// Project names or ids; none means the active project.
    #[serde(default)]
    projects: Vec<String>,
    /// Lifetime in seconds; absent means 24 hours and `0` means no expiry.
    #[serde(default)]
    expires_in_secs: Option<i64>,
}

/// The operator makes an agent credential directly. The token is in this response only.
async fn agents_create_credential(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
    Json(body): Json<AgentCredentialBody>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let lifetime = match body.expires_in_secs {
        None => Some(DEFAULT_AGENT_CREDENTIAL_SECS),
        Some(0) => None,
        Some(secs) => Some(secs),
    };
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let (view, token) = rt.mint_agent_credential(&body.name, body.role.as_deref(), &body.projects, lifetime, &attr)
        .map_err(|text| {
            if text.starts_with("unknown project") {
                typed_err(StatusCode::NOT_FOUND, "unknown_project", text)
            } else {
                err_resp(StatusCode::BAD_REQUEST, text)
            }
        })?;
    Ok(Json(serde_json::json!({
        "name": view.principal, "token_id": view.id, "token_prefix": view.token_prefix, "role": view.role,
        "project_ids": view.project_ids, "expires_at_ms": view.expires_at_ms, "token": token,
        "proxy_addr": rt.proxy_listen_addr.read().unwrap().clone(),
    })))
}

#[derive(Deserialize)]
struct AgentActivityQuery {
    #[serde(default)]
    limit: Option<usize>,
}

async fn agent_activity(
    State(rt): State<Arc<NodeRuntime>>,
    Path(name): Path<String>,
    Query(q): Query<AgentActivityQuery>,
) -> Json<serde_json::Value> {
    Json(rt.agent_activity(&name, q.limit.unwrap_or(50)))
}

#[derive(Deserialize)]
struct AgentScopeBody {
    project_id: String,
    enforced: bool,
}

async fn agents_set_scope(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
    Json(body): Json<AgentScopeBody>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let ids = rt.resolve_project_refs(std::slice::from_ref(&body.project_id))
        .map_err(|e| typed_err(StatusCode::NOT_FOUND, "unknown_project", e))?;
    let pid = &ids[0];
    spidertron_proxy::set_agent_scope_enforced(rt.store.as_ref(), pid, body.enforced)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(pid, &attr, "agents.scope", "project", pid,
        format!("Agents are {} this project's scope", if body.enforced { "now confined to" } else { "no longer confined to" }),
        serde_json::json!({ "enforced": body.enforced }));
    Ok(Json(serde_json::json!({
        "project_id": pid, "enforced": body.enforced,
        "scope_enforced_project_ids": spidertron_proxy::agent_scope_enforced_projects(rt.store.as_ref()),
    })))
}

async fn agent_remove_project(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
    Path((tid, pid)): Path<(String, String)>,
) -> Result<Json<ApiTokenPublicView>, ApiErr> {
    let view = rt.remove_agent_project(&tid, &pid).map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(&pid, &attr, "agents.remove_project", "token", &tid,
        format!("Removed this project from agent '{}'{}", view.principal, if view.revoked { " and revoked its credential" } else { "" }),
        serde_json::json!({ "token_id": tid, "revoked": view.revoked }));
    Ok(Json(view))
}

/// Reads (and discards) a small request body before an early rejection is sent. A client that
/// sent `Connection: close` gets the connection closed after the response; closing with unread
/// request bytes makes the OS send a reset, which can discard the 401/403 before the client reads
/// it (seen as "connection aborted" on Windows). Bodies over the limit are left unread.
async fn drain_then_reject(req: Request, resp: Response) -> Response {
    const DRAIN_LIMIT: usize = 64 * 1024;
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<usize>().ok());
    if declared.is_some_and(|len| len > 0 && len <= DRAIN_LIMIT) {
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            axum::body::to_bytes(req.into_body(), DRAIN_LIMIT),
        )
        .await;
    }
    resp
}

async fn auth_middleware(
    State(rt): State<Arc<NodeRuntime>>,
    mut req: Request,
    next: Next,
) -> Response {
    if req.method() == axum::http::Method::OPTIONS {
        return next.run(req).await;
    }

    // 1. Control API version negotiation (`X-Spidertron-API-Version`)
    let requested_ver = req
        .headers()
        .get("x-spidertron-api-version")
        .and_then(|v| v.to_str().ok());
    if let Err(msg) = check_api_version(requested_ver) {
        let mut resp = (
            StatusCode::UPGRADE_REQUIRED,
            Json(serde_json::json!({
                "code": "api_version_mismatch",
                "error": msg,
                "supported_versions": [CONTROL_API_VERSION],
            })),
        )
            .into_response();
        resp.headers_mut().insert(
            HeaderName::from_static("x-spidertron-api-version"),
            HeaderValue::from_static(CONTROL_API_VERSION),
        );
        return drain_then_reject(req, resp).await;
    }

    // 2. Credential resolution (root admin token OR scoped/revocable token)
    let bearer_tok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let query_tok = req.uri().query().and_then(|q| {
        q.split('&').find_map(|pair| {
            pair.split_once('=')
                .filter(|(k, v)| *k == "token" && !v.is_empty())
                .map(|(_, v)| v.to_string())
        })
    });

    let provided = bearer_tok.or(query_tok);
    let auth_ctx = match rt.resolve_auth_token(provided.as_deref()) {
        Ok(ctx) => ctx,
        Err((status, code, msg)) => {
            let st = StatusCode::from_u16(status).unwrap_or(StatusCode::UNAUTHORIZED);
            let mut resp = typed_err(st, code, msg).into_response();
            resp.headers_mut().insert(
                HeaderName::from_static("x-spidertron-api-version"),
                HeaderValue::from_static(CONTROL_API_VERSION),
            );
            return drain_then_reject(req, resp).await;
        }
    };

    // 3. Role capability & project scoping check
    if let Err((status, code, msg)) =
        authorize_request(&auth_ctx, req.method().as_str(), req.uri().path())
    {
        let st = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
        let mut resp = typed_err(st, code, msg).into_response();
        resp.headers_mut().insert(
            HeaderName::from_static("x-spidertron-api-version"),
            HeaderValue::from_static(CONTROL_API_VERSION),
        );
        return drain_then_reject(req, resp).await;
    }

    if let Some(agent) = auth_ctx.token_id.as_deref().and_then(|id| rt.paired_agent_token(id)) {
        rt.note_agent_request(&agent.id, req.method().as_str(), req.uri().path());
    }

    req.extensions_mut().insert(auth_ctx.clone());
    let mut resp = ACTIVE_AUTH_CONTEXT
        .scope(auth_ctx, next.run(req))
        .await;
    resp.headers_mut().insert(
        HeaderName::from_static("x-spidertron-api-version"),
        HeaderValue::from_static(CONTROL_API_VERSION),
    );
    resp
}

pub(crate) fn attribution_from_headers(
    headers: &HeaderMap,
    rt: &NodeRuntime,
    actor_override: Option<&str>,
    kind_override: Option<&str>,
    task_override: Option<&str>,
) -> ActorAttribution {
    // A paired agent is always itself: it cannot name another actor or call itself a person,
    // which is what scope confinement and the activity view rely on.
    if let Some(agent) = rt.current_paired_agent() {
        let task = task_override
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.to_string())
            .or_else(|| {
                headers.get("x-spidertron-task").and_then(|v| v.to_str().ok())
                    .filter(|s| !s.trim().is_empty()).map(|s| s.to_string())
            });
        return ActorAttribution::new(agent.principal, ActorKind::Agent, task)
            .with_basis(AttributionBasis::AgentToken);
    }
    let actor = actor_override
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            headers
                .get("x-spidertron-actor")
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or("operator");

    let kind = kind_override
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            headers
                .get("x-spidertron-actor-kind")
                .and_then(|v| v.to_str().ok())
        })
        .map(ActorKind::parse)
        .unwrap_or(ActorKind::Human);

    let task = task_override
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_string())
        .or_else(|| {
            headers
                .get("x-spidertron-task")
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.to_string())
        })
        .or_else(|| rt.proxy_ctx.current_task_id());

    // Anything else is the caller's claim. With a verified operator credential it is an
    // operator's claim; on a node without authentication nobody was verified at all.
    let basis = match crate::runtime::current_auth_context() {
        None => AttributionBasis::Unknown,
        Some(auth) if auth.token_id.is_none() && auth.principal == "local-dev" => AttributionBasis::Unauthenticated,
        Some(_) => AttributionBasis::OperatorClaim,
    };
    ActorAttribution::new(actor, kind, task).with_basis(basis)
}

#[derive(Serialize)]
struct StatusResponse {
    version: String,
    api_version: &'static str,
    build_revision: String,
    build_compiled_utc: String,
    node_id: String,
    public_key_hex: String,
    storage_backend: &'static str,
    proxy_addr: String,
    upstream_proxy: Option<String>,
    active_project_id: String,
    active_task_id: Option<String>,
    default_actor_name: String,
    intercept_enabled: bool,
    intercept_responses: bool,
    intercept_scope_only: bool,
    auth_enabled: bool,
    authenticated_principal: String,
    authenticated_role: &'static str,
    latest_event_seq: u64,
    peer_layer: crate::identity::PeerLayerStatus,
}

async fn get_status(
    State(rt): State<Arc<NodeRuntime>>,
    Extension(auth): Extension<AuthContext>,
) -> Json<StatusResponse> {
    let info = spidertron_core::build_info::build_info();
    tracing::debug!("GET /api/status authenticated (v{})", info.version);
    Json(StatusResponse {
        version: info.version,
        api_version: CONTROL_API_VERSION,
        build_revision: info.revision,
        build_compiled_utc: info.compiled_utc,
        node_id: rt.identity.node_id.clone(),
        public_key_hex: rt.identity.public_key_hex.clone(),
        storage_backend: rt.store.backend_name(),
        proxy_addr: rt.proxy_listen_addr.read().unwrap().clone(),
        upstream_proxy: rt.proxy_ctx.current_upstream_proxy(),
        active_project_id: rt.proxy_ctx.current_project_id(),
        active_task_id: rt.proxy_ctx.current_task_id(),
        default_actor_name: rt.proxy_ctx.current_default_actor(),
        intercept_enabled: rt.proxy_ctx.intercept.is_enabled(),
        intercept_responses: rt.proxy_ctx.intercept.intercept_responses(),
        intercept_scope_only: rt.proxy_ctx.intercept.scope_only(),
        auth_enabled: rt.auth_token.is_some() || !rt.list_api_tokens().is_empty(),
        authenticated_principal: auth.principal,
        authenticated_role: auth.role.as_str(),
        latest_event_seq: rt.event_log.latest_seq(),
        peer_layer: rt.peer_status.clone(),
    })
}

async fn get_update_status(
    State(rt): State<Arc<NodeRuntime>>,
) -> Json<spidertron_core::updater::UpdateStatusSnapshot> {
    Json(rt.update_snapshot())
}

async fn trigger_update_check(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
) -> Json<spidertron_core::updater::UpdateStatusSnapshot> {
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let snap = rt.run_update_check().await;
    let pid = rt.proxy_ctx.current_project_id();
    rt.record_action(
        &pid,
        &attr,
        "update_check",
        "node",
        &rt.identity.node_id,
        snap.message.clone(),
        serde_json::json!({
            "phase": snap.phase,
            "latest_version": snap.latest_version,
            "installed_version": snap.installed_version,
        }),
    );
    Json(snap)
}

async fn trigger_update_apply(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
) -> Json<spidertron_core::updater::UpdateStatusSnapshot> {
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let snap = rt.run_update_apply().await;
    let pid = rt.proxy_ctx.current_project_id();
    rt.record_action(
        &pid,
        &attr,
        "update_apply",
        "node",
        &rt.identity.node_id,
        snap.message.clone(),
        serde_json::json!({
            "phase": snap.phase,
            "latest_version": snap.latest_version,
            "installed_version": snap.installed_version,
        }),
    );
    Json(snap)
}

async fn trigger_update_restart(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let pid = rt.proxy_ctx.current_project_id();
    match rt.trigger_restart() {
        Ok(()) => {
            rt.record_action(
                &pid,
                &attr,
                "update_restart",
                "node",
                &rt.identity.node_id,
                "Restarting Spidertron process to load updated binary",
                serde_json::json!({ "restarting": true }),
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "restarting": true,
                    "message": "Restarting Spidertron..."
                })),
            )
                .into_response()
        }
        Err(err) => typed_err(StatusCode::NOT_IMPLEMENTED, "restart_unavailable", err).into_response(),
    }
}

async fn get_ca_pem(State(rt): State<Arc<NodeRuntime>>) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "application/x-pem-file"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"spidertron-ca.pem\"",
            ),
        ],
        rt.proxy_ctx.ca.cert_pem(),
    )
}

async fn get_ca_der(State(rt): State<Arc<NodeRuntime>>) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "application/pkix-cert"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"spidertron-ca.der\"",
            ),
        ],
        rt.proxy_ctx.ca.cert_der(),
    )
}

async fn get_ca_info(State(rt): State<Arc<NodeRuntime>>) -> Json<CaInfo> {
    Json(rt.proxy_ctx.ca.info())
}

#[derive(Deserialize)]
struct ImportCaReq {
    cert_pem: String,
    key_pem: String,
}

async fn import_ca_pem(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
    Json(body): Json<ImportCaReq>,
) -> Result<Json<CaInfo>, ApiErr> {
    let info = rt
        .proxy_ctx
        .ca
        .import_pem(rt.store.as_ref(), &body.cert_pem, &body.key_pem)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let pid = rt.proxy_ctx.current_project_id();
    rt.record_action(
        &pid,
        &attr,
        "ca.import",
        "ca",
        &info.sha256_fingerprint,
        format!("Imported Root CA ({})", &info.sha256_fingerprint[..12]),
        serde_json::json!({ "sha256_fingerprint": info.sha256_fingerprint }),
    );
    Ok(Json(info))
}

async fn rotate_ca(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
) -> Result<Json<CaInfo>, ApiErr> {
    let info = rt
        .proxy_ctx
        .ca
        .rotate(rt.store.as_ref())
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let pid = rt.proxy_ctx.current_project_id();
    rt.record_action(
        &pid,
        &attr,
        "ca.rotate",
        "ca",
        &info.sha256_fingerprint,
        format!("Rotated Root CA ({})", &info.sha256_fingerprint[..12]),
        serde_json::json!({ "sha256_fingerprint": info.sha256_fingerprint }),
    );
    Ok(Json(info))
}

async fn list_listeners(State(rt): State<Arc<NodeRuntime>>) -> Json<Vec<ListenerSpec>> {
    Json(rt.list_listeners())
}

#[derive(Deserialize)]
struct AddListenerReq {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    listen_addr: String,
    #[serde(default)]
    invisible_mode: bool,
    #[serde(default)]
    redirect_host: Option<String>,
    #[serde(default)]
    redirect_port: Option<u16>,
    #[serde(default)]
    redirect_tls: Option<bool>,
}

async fn add_listener(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
    Json(body): Json<AddListenerReq>,
) -> Result<Json<ListenerSpec>, ApiErr> {
    let spec = ListenerSpec {
        id: body.id,
        name: body.name,
        listen_addr: body.listen_addr,
        invisible_mode: body.invisible_mode,
        redirect_host: body.redirect_host,
        redirect_port: body.redirect_port,
        redirect_tls: body.redirect_tls,
    };
    let active = rt
        .add_listener(spec)
        .await
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let pid = rt.proxy_ctx.current_project_id();
    rt.record_action(
        &pid,
        &attr,
        "listener.add",
        "listener",
        &active.id,
        format!("Started proxy listener '{}' on {}", active.name, active.listen_addr),
        serde_json::json!({
            "listen_addr": active.listen_addr,
            "invisible_mode": active.invisible_mode,
            "redirect_host": active.redirect_host,
            "redirect_port": active.redirect_port,
        }),
    );
    Ok(Json(active))
}

async fn delete_listener(
    State(rt): State<Arc<NodeRuntime>>,
    Path(lid): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    rt.remove_listener(&lid)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let pid = rt.proxy_ctx.current_project_id();
    rt.record_action(
        &pid,
        &attr,
        "listener.delete",
        "listener",
        &lid,
        format!("Stopped proxy listener {lid}"),
        serde_json::json!({}),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn get_routing_config(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Json<RoutingConfig> {
    let cfg = load_project_routing_config(rt.store.as_ref(), &pid);
    Json(cfg.redacted())
}

async fn put_routing_config(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(mut cfg): Json<RoutingConfig>,
) -> Result<Json<RoutingConfig>, ApiErr> {
    // Preserve previously stored secret credentials when caller echoes back `<REDACTED>`.
    let existing = load_project_routing_config(rt.store.as_ref(), &pid);
    for r in &mut cfg.routes {
        if r.proxy_password.as_deref() == Some("<REDACTED>") {
            if let Some(prev) = existing.routes.iter().find(|p| p.id == r.id) {
                r.proxy_password = prev.proxy_password.clone();
            }
        }
    }
    for m in &mut cfg.mtls_profiles {
        if m.key_pem == "<REDACTED>" {
            if let Some(prev) = existing.mtls_profiles.iter().find(|p| p.id == m.id) {
                m.key_pem = prev.key_pem.clone();
            }
        }
    }

    save_project_routing_config(rt.store.as_ref(), &pid, &cfg)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "routing.update",
        "routing",
        &pid,
        format!(
            "Updated routing profile ({} route(s), {} DNS override(s), {} pass-through, {} mTLS)",
            cfg.routes.len(),
            cfg.dns_overrides.len(),
            cfg.tls_passthrough.len(),
            cfg.mtls_profiles.len(),
        ),
        serde_json::json!({
            "verify_upstream_certs": cfg.tls_trust.verify_upstream_certs,
            "ip_preference": cfg.ip_preference,
            "connect_timeout_ms": cfg.connect_timeout_ms,
            "io_timeout_ms": cfg.io_timeout_ms,
        }),
    );
    Ok(Json(cfg.redacted()))
}

async fn get_session_workspace(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Json<SessionWorkspace> {
    Json(load_session_workspace(rt.store.as_ref(), &pid).redacted())
}

async fn put_session_workspace(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(ws): Json<SessionWorkspace>,
) -> Result<Json<SessionWorkspace>, ApiErr> {
    let saved = save_session_workspace_preserving_secrets(rt.store.as_ref(), &pid, ws)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "sessions.update",
        "sessions",
        &pid,
        format!(
            "Updated sessions workspace ({} session(s), {} env(s), {} rule(s))",
            saved.sessions.len(),
            saved.environments.len(),
            saved.rules.len()
        ),
        serde_json::json!({
            "sessions_count": saved.sessions.len(),
            "environments_count": saved.environments.len(),
            "rules_count": saved.rules.len(),
        }),
    );
    Ok(Json(saved))
}

// --- Bounded local/testnet chain inspection (CHAIN-01) ---

#[derive(Deserialize)]
struct ChainReadReq { rpc_url: String, chain_id: u64, #[serde(default)] allow_testnet: bool, #[serde(flatten)] operation: ChainReadOperation }

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum ChainReadOperation {
    State { address: String, #[serde(default = "latest_block")] block: String },
    Contract { address: String, storage_slot: Option<String>, #[serde(default = "latest_block")] block: String },
    Call { to: String, data: String, from: Option<String>, #[serde(default = "latest_block")] block: String },
}
fn latest_block() -> String { "latest".into() }

#[derive(Deserialize)]
struct ChainSendReq { rpc_url: String, chain_id: u64, #[serde(default)] allow_testnet: bool, signed_tx: String, #[serde(default)] disposable_wallet: bool }

/// Node API callers may only use endpoints selected by the operator at node startup.
/// A URL repeated in a request is not an approval: scoped read tokens could otherwise
/// make the node POST JSON-RPC to any loopback service before chain ID validation.
fn require_operator_chain_rpc_url(rpc_url: &str, allowlist: Option<&str>) -> Result<(), ApiErr> {
    validate_rpc_url(rpc_url)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let approved = allowlist
        .is_some_and(|urls| urls.split_ascii_whitespace().any(|url| url == rpc_url));
    if !approved {
        return Err(err_resp(StatusCode::FORBIDDEN, "RPC endpoint is not in SPIDERTRON_CHAIN_RPC_URLS"));
    }
    Ok(())
}

async fn chain_read(State(rt): State<Arc<NodeRuntime>>, Path(pid): Path<String>, Extension(auth): Extension<AuthContext>, headers: HeaderMap, Json(body): Json<ChainReadReq>) -> Result<Json<serde_json::Value>, ApiErr> {
    require_operator_chain_rpc_url(&body.rpc_url, std::env::var("SPIDERTRON_CHAIN_RPC_URLS").ok().as_deref())?;
    let (operation_name, command) = match body.operation {
        ChainReadOperation::State { address, block } => ("state", ChainCommand::State { address, block }),
        ChainReadOperation::Contract { address, storage_slot, block } => ("contract", ChainCommand::Contract { address, storage_slot, block }),
        ChainReadOperation::Call { to, data, from, block } => ("call", ChainCommand::Call { to, data, from, block }),
    };
    let output = execute_chain(ChainRequest { rpc_url: body.rpc_url, chain_id: body.chain_id, allow_testnet: body.allow_testnet, command }).await.map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let attr = chain_api_attribution(&headers, &rt, &auth);
    rt.record_action(&pid, &attr, "chain.read", "chain", &body.chain_id.to_string(), format!("Ran bounded chain {operation_name} inspection"), serde_json::json!({ "operation": operation_name, "chain_id": body.chain_id, "allow_testnet": body.allow_testnet }));
    Ok(Json(output))
}

async fn chain_send(State(rt): State<Arc<NodeRuntime>>, Path(pid): Path<String>, Extension(auth): Extension<AuthContext>, headers: HeaderMap, Json(body): Json<ChainSendReq>) -> Result<Json<serde_json::Value>, ApiErr> {
    require_operator_chain_rpc_url(&body.rpc_url, std::env::var("SPIDERTRON_CHAIN_RPC_URLS").ok().as_deref())?;
    let output = execute_chain(ChainRequest { rpc_url: body.rpc_url, chain_id: body.chain_id, allow_testnet: body.allow_testnet, command: ChainCommand::SendRaw { signed_tx: body.signed_tx, disposable_wallet: body.disposable_wallet } }).await.map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let attr = chain_api_attribution(&headers, &rt, &auth);
    rt.record_action(&pid, &attr, "chain.send_raw", "chain", &body.chain_id.to_string(), "Broadcast a pre-signed disposable-wallet transaction", serde_json::json!({ "chain_id": body.chain_id, "allow_testnet": body.allow_testnet, "disposable_wallet": body.disposable_wallet, "transaction_hash": output.get("transaction_hash").cloned().unwrap_or(serde_json::Value::Null) }));
    Ok(Json(output))
}

fn chain_api_attribution(headers: &HeaderMap, rt: &NodeRuntime, auth: &AuthContext) -> ActorAttribution {
    if rt.current_paired_agent().is_some() { return attribution_from_headers(headers, rt, None, None, None); }
    let task = headers.get("x-spidertron-task").and_then(|v| v.to_str().ok()).map(str::trim).filter(|v| !v.is_empty()).map(str::to_string).or_else(|| rt.proxy_ctx.current_task_id());
    let basis = if auth.token_id.is_none() && auth.principal == "local-dev" { AttributionBasis::Unauthenticated } else { AttributionBasis::OperatorClaim };
    ActorAttribution::new(auth.principal.clone(), ActorKind::Human, task).with_basis(basis)
}

// --- Scoped Revocable Credentials (PAR-28) ---

async fn list_api_tokens(State(rt): State<Arc<NodeRuntime>>) -> Json<Vec<ApiTokenPublicView>> {
    Json(rt.list_api_tokens())
}

#[derive(Deserialize)]
struct CreateApiTokenReq {
    #[serde(default)]
    name: String,
    principal: String,
    #[serde(default = "default_read_only_role")]
    role: String,
    #[serde(default)]
    project_ids: Vec<String>,
    #[serde(default)]
    expires_at_ms: Option<i64>,
    #[serde(default)]
    expires_in_secs: Option<i64>,
}

fn default_read_only_role() -> String {
    "read_only".to_string()
}

async fn create_api_token(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
    Json(body): Json<CreateApiTokenReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let role = ApiTokenRole::parse(&body.role).map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let expires_at_ms = body.expires_at_ms.or_else(|| {
        body.expires_in_secs
            .filter(|s| *s > 0)
            .map(|s| now_ms().saturating_add(s.saturating_mul(1000)))
    });
    let (view, plaintext) = rt
        .create_api_token(
            body.name,
            body.principal,
            role,
            body.project_ids,
            expires_at_ms,
        )
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let pid = rt.proxy_ctx.current_project_id();
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "token.create",
        "token",
        &view.id,
        format!(
            "Created {} credential '{}' for principal '{}'",
            view.role.as_str(),
            view.name,
            view.principal
        ),
        serde_json::json!({
            "token_id": view.id,
            "principal": view.principal,
            "role": view.role,
            "project_ids": view.project_ids,
            "expires_at_ms": view.expires_at_ms,
        }),
    );
    Ok(Json(serde_json::json!({
        "token": plaintext,
        "credential": view,
    })))
}

async fn revoke_api_token(
    State(rt): State<Arc<NodeRuntime>>,
    Path(tid): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ApiTokenPublicView>, ApiErr> {
    let view = rt
        .revoke_api_token(&tid)
        .map_err(|e| err_resp(StatusCode::NOT_FOUND, e))?;
    let pid = rt.proxy_ctx.current_project_id();
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "token.revoke",
        "token",
        &view.id,
        format!(
            "Revoked credential '{}' (principal '{}')",
            view.name, view.principal
        ),
        serde_json::json!({ "token_id": view.id, "principal": view.principal }),
    );
    Ok(Json(view))
}

// --- Sequenced Event Cursors & Live WebSocket Stream (PAR-28) ---

#[derive(Deserialize)]
struct EventsQuery {
    #[serde(default)]
    since: u64,
    #[serde(default = "default_events_limit")]
    limit: usize,
}

fn default_events_limit() -> usize {
    200
}

async fn list_events_since(
    State(rt): State<Arc<NodeRuntime>>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<EventsQuery>,
) -> Json<EventBatchResponse> {
    Json(rt.event_log.query_since(q.since, q.limit, &auth))
}

#[derive(Deserialize)]
struct WsEventsQuery {
    #[serde(default)]
    since: Option<u64>,
}

async fn ws_events(
    ws: WebSocketUpgrade,
    State(rt): State<Arc<NodeRuntime>>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<WsEventsQuery>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws_events(socket, rt, auth, q.since))
}

async fn handle_ws_events(
    mut socket: WebSocket,
    rt: Arc<NodeRuntime>,
    auth: AuthContext,
    since: Option<u64>,
) {
    tracing::info!(
        "control API WebSocket client connected (principal={}, since={:?})",
        auth.principal,
        since
    );
    let (backlog, resync, mut rx) = rt.event_log.subscribe_from(since, &auth);
    let mut last_sent_seq = since.unwrap_or(0);

    if let Some((requested_since, oldest, latest)) = resync {
        let notice = serde_json::json!({
            "seq": latest,
            "timestamp_ms": now_ms(),
            "type": "resync_required",
            "data": {
                "requested_since": requested_since,
                "oldest_available_seq": oldest,
                "latest_seq": latest,
            }
        });
        if socket.send(Message::Text(notice.to_string().into())).await.is_err() {
            return;
        }
    }

    for ev in backlog {
        if ev.seq <= last_sent_seq {
            continue;
        }
        last_sent_seq = ev.seq;
        if let Ok(json) = serde_json::to_string(&ev) {
            if socket.send(Message::Text(json.into())).await.is_err() {
                return;
            }
        }
    }

    loop {
        match rx.recv().await {
            Ok(ev) => {
                if ev.seq <= last_sent_seq || !event_allowed_for_auth(&ev.event, &auth) {
                    continue;
                }
                last_sent_seq = ev.seq;
                if let Ok(json) = serde_json::to_string(&ev) {
                    if socket.send(Message::Text(json.into())).await.is_err() {
                        break;
                    }
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                let latest = rt.event_log.latest_seq();
                let notice = serde_json::json!({
                    "seq": latest,
                    "timestamp_ms": now_ms(),
                    "type": "resync_required",
                    "data": {
                        "requested_since": last_sent_seq,
                        "skipped_events": skipped,
                        "latest_seq": latest,
                    }
                });
                if socket.send(Message::Text(notice.to_string().into())).await.is_err() {
                    break;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

// --- Projects ---

async fn list_projects(
    State(rt): State<Arc<NodeRuntime>>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let projects: Vec<_> = rt
        .store
        .list_projects()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .into_iter()
        .filter(|p| auth.allows_project(&p.id))
        .collect();
    let active_project_id = rt.proxy_ctx.current_project_id();
    let visible_active = if auth.allows_project(&active_project_id) {
        active_project_id
    } else {
        projects.first().map(|p| p.id.clone()).unwrap_or_default()
    };
    Ok(Json(serde_json::json!({
        "active_project_id": visible_active,
        "projects": projects
    })))
}

#[derive(Deserialize)]
struct CreateProjectReq {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    activate: bool,
}

async fn create_project(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
    Json(body): Json<CreateProjectReq>,
) -> Result<Json<spidertron_store::Project>, ApiErr> {
    if body.name.trim().is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "project name required"));
    }
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let project = rt
        .store
        .create_project(&body.name, &body.description, &attr.actor_name)
        .map_err(|e| err_resp(StatusCode::CONFLICT, e.to_string()))?;
    if body.activate {
        rt.proxy_ctx.set_active_project(project.id.clone());
        rt.proxy_ctx.set_active_task(None);
    }
    rt.record_action(
        &project.id,
        &attr,
        "project.create",
        "project",
        &project.id,
        format!("Created project '{}'", project.name),
        serde_json::json!({ "name": project.name, "activated": body.activate }),
    );
    Ok(Json(project))
}

#[derive(Deserialize)]
struct SetActiveProjectReq {
    project_id: String,
    default_actor_name: Option<String>,
    upstream_proxy: Option<String>,
}

async fn set_active_project(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
    Json(body): Json<SetActiveProjectReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let proj = rt
        .store
        .get_project(&body.project_id)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "project not found"))?;
    rt.proxy_ctx.set_active_project(proj.id.clone());
    rt.proxy_ctx.set_active_task(None);
    if let Some(ref actor) = body.default_actor_name {
        rt.proxy_ctx.set_default_actor(actor.clone());
    }
    if let Some(ref up) = body.upstream_proxy {
        rt.proxy_ctx.set_upstream_proxy(if up.trim().is_empty() {
            None
        } else {
            Some(up.trim().to_string())
        });
    }
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &proj.id,
        &attr,
        "project.activate",
        "project",
        &proj.id,
        format!("Switched active project to '{}'", proj.name),
        serde_json::json!({ "project_id": proj.id }),
    );
    Ok(Json(serde_json::json!({ "active_project_id": proj.id, "project": proj })))
}

// --- Tasks ---

async fn list_tasks(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Result<Json<Vec<TaskRecord>>, ApiErr> {
    let tasks = rt
        .store
        .list_tasks(&pid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(tasks))
}

#[derive(Deserialize)]
struct CreateTaskReq {
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_open")]
    status: String,
    #[serde(default)]
    assignee: String,
    #[serde(default)]
    external_ref: String,
    #[serde(default)]
    activate: bool,
}

fn default_open() -> String {
    "open".into()
}

async fn create_task(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateTaskReq>,
) -> Result<Json<TaskRecord>, ApiErr> {
    if body.title.trim().is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "task title required"));
    }
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let now = now_ms();
    let rec = TaskRecord {
        id: new_id(),
        project_id: pid.clone(),
        title: body.title.trim().to_string(),
        description: body.description,
        status: body.status,
        assignee: if body.assignee.is_empty() {
            attr.actor_name.clone()
        } else {
            body.assignee
        },
        external_ref: body.external_ref,
        created_by: attr.actor_name.clone(),
        created_at_ms: now,
        updated_at_ms: now,
    };
    let saved = rt
        .store
        .create_task(&rec)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    if body.activate {
        rt.proxy_ctx.set_active_task(Some(saved.id.clone()));
    }
    let mut act_attr = attr;
    act_attr.task_id = Some(saved.id.clone());
    rt.record_action(
        &pid,
        &act_attr,
        "task.create",
        "task",
        &saved.id,
        format!("Created task '{}'", saved.title),
        serde_json::json!({ "external_ref": saved.external_ref, "assignee": saved.assignee }),
    );
    Ok(Json(saved))
}

#[derive(Deserialize)]
struct UpdateTaskReq {
    status: Option<String>,
    assignee: Option<String>,
    title: Option<String>,
    description: Option<String>,
    external_ref: Option<String>,
}

async fn update_task(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, tid)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<UpdateTaskReq>,
) -> Result<Json<TaskRecord>, ApiErr> {
    let saved = rt
        .store
        .update_task(
            &pid,
            &tid,
            body.status.as_deref(),
            body.assignee.as_deref(),
            body.title.as_deref(),
            body.description.as_deref(),
            body.external_ref.as_deref(),
        )
        .map_err(|e| err_resp(StatusCode::NOT_FOUND, e.to_string()))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, Some(&tid));
    rt.record_action(
        &pid,
        &attr,
        "task.update",
        "task",
        &tid,
        format!("Updated task '{}' (status={})", saved.title, saved.status),
        serde_json::json!({ "status": saved.status, "assignee": saved.assignee }),
    );
    Ok(Json(saved))
}

#[derive(Deserialize)]
struct SetActiveTaskReq {
    task_id: Option<String>,
    default_actor_name: Option<String>,
}

async fn set_active_task(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
    Json(body): Json<SetActiveTaskReq>,
) -> Json<serde_json::Value> {
    let cleaned = body
        .task_id
        .and_then(|t| if t.trim().is_empty() { None } else { Some(t) });
    rt.proxy_ctx.set_active_task(cleaned.clone());
    if let Some(ref actor) = body.default_actor_name {
        rt.proxy_ctx.set_default_actor(actor.clone());
    }
    let pid = rt.proxy_ctx.current_project_id();
    let attr = attribution_from_headers(&headers, &rt, None, None, cleaned.as_deref());
    rt.record_action(
        &pid,
        &attr,
        "task.activate",
        "task",
        cleaned.as_deref().unwrap_or(""),
        format!("Set active proxy task to {:?}", cleaned),
        serde_json::json!({ "task_id": cleaned, "default_actor_name": rt.proxy_ctx.current_default_actor() }),
    );
    Json(serde_json::json!({
        "active_task_id": cleaned,
        "default_actor_name": rt.proxy_ctx.current_default_actor()
    }))
}

// --- Actions (Named Attribution Audit) ---

#[derive(Deserialize, Default)]
struct ActionQuery {
    actor_name: Option<String>,
    action_type: Option<String>,
    task_id: Option<String>,
    limit: Option<usize>,
}

async fn list_actions(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    Query(q): Query<ActionQuery>,
) -> Result<Json<Vec<spidertron_store::ActionRecord>>, ApiErr> {
    let items = rt
        .store
        .list_actions(
            &pid,
            &ActionFilter {
                actor_name: q.actor_name,
                action_type: q.action_type,
                task_id: q.task_id,
                limit: q.limit.unwrap_or(200),
            },
        )
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(items))
}

// --- Exchanges / History ---

#[derive(Deserialize, Default)]
struct ExchangeQuery {
    scheme: Option<String>,
    host: Option<String>,
    host_exact: Option<String>,
    port: Option<u16>,
    method: Option<String>,
    path: Option<String>,
    path_prefix: Option<String>,
    status_min: Option<u16>,
    status_max: Option<u16>,
    content_type: Option<String>,
    source: Option<String>,
    actor_name: Option<String>,
    attribution_basis: Option<String>,
    task_id: Option<String>,
    in_scope_only: Option<bool>,
    websockets_only: Option<bool>,
    search: Option<String>,
    is_regex: Option<bool>,
    httpql: Option<String>,
    sort_by: Option<String>,
    sort_dir: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

fn format_headers_for_httpql(headers: &[spidertron_core::http::RawHeader]) -> String {
    let mut out = String::new();
    for h in headers {
        out.push_str(&h.name);
        out.push_str(": ");
        out.push_str(&h.value);
        out.push('\n');
    }
    out
}

fn eval_httpql_for_summary(
    compiled: &spidertron_core::httpql::HttpqlQuery,
    summary: &spidertron_store::ExchangeSummary,
    detail: Option<&spidertron_store::HistoryText>,
) -> bool {
    let req_headers = detail
        .map(|d| format_headers_for_httpql(&d.req_headers))
        .unwrap_or_default();
    let resp_headers = detail
        .map(|d| format_headers_for_httpql(&d.resp_headers))
        .unwrap_or_default();
    let view = HttpExchangeView {
        sequence_num: summary.sequence_num,
        scheme: &summary.scheme,
        host: &summary.host,
        port: summary.port,
        method: &summary.method,
        path: &summary.path,
        query: &summary.query,
        protocol: &summary.http_version,
        status_code: summary.status_code,
        content_type: &summary.content_type,
        req_len: summary.req_len,
        resp_len: summary.resp_len,
        duration_ms: summary.duration_ms,
        source: summary.source.as_str(),
        actor_name: &summary.actor_name,
        actor_kind: summary.actor_kind.as_str(),
        actor_basis: summary.attribution_basis.as_str(),
        task_id: summary.task_id.as_deref(),
        tags: &summary.tags,
        note: &summary.notes,
        in_scope: summary.in_scope,
        is_websocket: summary.is_websocket,
        attempt_state: &summary.attempt_state,
        failure_stage: &summary.failure_stage,
        error_text: &summary.error_text,
        req_text: detail.map_or("", |d| d.req_text.as_str()),
        resp_text: detail.map_or("", |d| d.resp_text.as_str()),
        req_headers_text: &req_headers,
        resp_headers_text: &resp_headers,
    };
    compiled.matches_http(&view)
}

async fn list_exchanges(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    Query(q): Query<ExchangeQuery>,
) -> Result<Json<Vec<spidertron_store::ExchangeSummary>>, ApiErr> {
    let compiled_httpql = match q.httpql.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(expr) => Some(parse_httpql(expr).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "code": "invalid_httpql",
                    "error": e.to_string(),
                    "detail": e,
                })),
            )
        })?),
        None => None,
    };

    let req_limit = q.limit.unwrap_or(250);
    let req_offset = q.offset.unwrap_or(0);
    let has_custom_post = compiled_httpql.is_some() || q.sort_by.is_some();
    let required_status = compiled_httpql.as_ref().and_then(|q| q.required_http_status());

    let filter = ExchangeFilter {
        scheme: q.scheme,
        host: q.host,
        host_exact: q.host_exact,
        port: q.port,
        method: q.method,
        path_contains: q.path,
        path_prefix: q.path_prefix,
        status_min: q.status_min.into_iter().chain(required_status).max(),
        status_max: q.status_max.into_iter().chain(required_status).min(),
        content_type: q.content_type,
        source: q.source,
        actor_name: q.actor_name,
        attribution_basis: q.attribution_basis,
        task_id: q.task_id,
        in_scope_only: q.in_scope_only.unwrap_or(false),
        websockets_only: q.websockets_only.unwrap_or(false),
        search: q.search,
        is_regex: q.is_regex.unwrap_or(false),
        limit: req_limit,
        offset: req_offset,
    };
    let limit = if req_limit == 0 && !has_custom_post {
        200
    } else {
        req_limit.min(5000)
    };
    let ascending = q.sort_by.is_some()
        && q.sort_dir
            .as_deref()
            .is_some_and(|d| d.eq_ignore_ascii_case("asc"));
    let order =
        spidertron_store::HistoryOrder::new(q.sort_by.as_deref().unwrap_or("seq"), ascending);
    let mut search = spidertron_store::HistorySearch::new(filter, order, limit)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    // Each blocking task owns one database page. Dropping an HTTP request
    // therefore stops a long search before it schedules another page.
    let context = Arc::new((Arc::clone(&rt.store), pid, compiled_httpql));
    loop {
        let batch = Arc::clone(&context);
        let (next, done) = tokio::task::spawn_blocking(move || {
            let (store, project, query) = batch.as_ref();
            let needs_detail = query.as_ref().is_some_and(|q| q.needs_raw_bodies());
            let done = search.read_page(store.as_ref(), project, needs_detail, |row, detail| {
                query
                    .as_ref()
                    .is_none_or(|q| eval_httpql_for_summary(q, row, detail))
            });
            (search, done)
        })
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        if done.map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))? {
            return Ok(Json(next.rows));
        }
        search = next;
    }
}

#[derive(Deserialize, Default)]
struct SiteMapQuery {
    in_scope_only: Option<bool>,
    host: Option<String>,
}

fn compute_site_map(rt: &NodeRuntime, pid: &str, opts: &SiteMapOptions) -> Result<SiteMapTree, ApiErr> {
    let findings = rt
        .store
        .list_findings(pid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let scope_rules = rt
        .store
        .list_scope_rules(pid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let finding_inputs: Vec<SiteMapFindingInput> = findings
        .into_iter()
        .map(|f| SiteMapFindingInput {
            exchange_id: f.exchange_id,
            severity: f.severity,
            status: f.status,
        })
        .collect();
    let mut builder = SiteMapBuilder::new(&finding_inputs, &scope_rules, opts);
    let mut before_sequence = None;
    const PAGE_SIZE: usize = 1000;
    loop {
        let page = rt.store
            .list_project_exchange_summaries_page(pid, before_sequence, PAGE_SIZE)
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let page_len = page.len();
        for s in page {
            before_sequence = Some(s.sequence_num);
            builder.record_exchange(&SiteMapExchangeInput {
                id: s.id,
                sequence_num: s.sequence_num,
                scheme: s.scheme,
                host: s.host,
                port: s.port,
                method: s.method,
                path: s.path,
                query: s.query,
                status_code: s.status_code,
                content_type: s.content_type,
                resp_len: s.resp_len,
                in_scope: s.in_scope,
                is_websocket: s.is_websocket,
                created_at_ms: s.created_at_ms,
            });
        }
        if page_len < PAGE_SIZE { break; }
    }
    Ok(builder.finish())
}

async fn get_site_map(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    Query(q): Query<SiteMapQuery>,
) -> Result<Json<SiteMapTree>, ApiErr> {
    let tree = compute_site_map(
        &rt,
        &pid,
        &SiteMapOptions {
            in_scope_only: q.in_scope_only.unwrap_or(false),
            host_filter: q.host,
        },
    )?;
    Ok(Json(tree))
}

#[derive(Deserialize)]
struct StartSiteMapAuditReq {
    node_id: String,
    #[serde(default)]
    audit_level: AuditLevel,
    #[serde(default = "default_qs_max_audit_items")]
    max_audit_items: u32,
    #[serde(default = "default_qs_max_audit_requests")]
    max_audit_requests: u32,
    #[serde(default)]
    requests_per_second: Option<f64>,
    #[serde(default)]
    allow_state_changing: bool,
}

fn default_qs_max_audit_items() -> u32 {
    spidertron_proxy::quickscan::DEFAULT_SELECTED_AUDIT_ITEMS
}

fn find_site_map_node<'a>(nodes: &'a [SiteMapNode], id: &str) -> Option<&'a SiteMapNode> {
    for node in nodes {
        if node.id == id {
            return Some(node);
        }
        if let Some(found) = find_site_map_node(&node.children, id) {
            return Some(found);
        }
    }
    None
}

#[derive(Deserialize)]
struct SiteMapReportsQuery {
    node_id: String,
}

async fn list_site_map_reports(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    Query(query): Query<SiteMapReportsQuery>,
) -> Result<Json<Vec<spidertron_proxy::quickscan::NodeReportSummary>>, ApiErr> {
    rt.quickscan.saved_node_reports(&pid, &query.node_id).map(Json).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))
}

#[derive(Deserialize)]
struct StartSiteMapCrawlReq {
    node_id: String,
    #[serde(default)] mode: QuickScanMode,
    #[serde(default = "default_qs_max_pages")] max_pages: u32,
    #[serde(default = "default_qs_max_depth")] max_depth: u32,
    #[serde(default)] engine: CrawlEngine,
    #[serde(default = "default_qs_max_audit_requests")] max_audit_requests: u32,
    #[serde(default)] audit_level: AuditLevel,
    #[serde(default)] requests_per_second: Option<f64>,
    #[serde(default)] allow_state_changing: bool,
}

async fn start_site_map_crawl(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<StartSiteMapCrawlReq>,
) -> Result<Json<QuickScanJobRecord>, ApiErr> {
    // Zero means no page limit.
    let seed_limit = if body.max_pages == 0 { usize::MAX } else { body.max_pages as usize };
    spidertron_proxy::quickscan::validate_crawl_depth(body.max_depth)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    if body.allow_state_changing {
        return Err(err_resp(StatusCode::BAD_REQUEST, "Site Map branch crawl supports GET seeds only; audit recorded POST inputs separately"));
    }
    let tree = compute_site_map(&rt, &pid, &SiteMapOptions::default())?;
    let node = find_site_map_node(&tree.roots, &body.node_id)
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "Site Map node not found"))?;
    let seed = CrawlUrl {
        scheme: node.scheme.clone(), host: node.host.clone(), port: node.port,
        path: node.path.clone(), query: String::new(),
    };
    let mut additional_seed_urls = Vec::new();
    let mut seen = HashSet::new();
    let mut before_sequence = None;
    const PAGE_SIZE: usize = 1000;
    loop {
        let page = rt.store.list_origin_exchange_summaries_page(
            &pid, &node.scheme, &node.host, node.port, before_sequence, PAGE_SIZE,
        ).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let page_len = page.len();
        for exchange in page {
            before_sequence = Some(exchange.sequence_num);
            if !exchange.method.eq_ignore_ascii_case("GET")
                || exchange.status_code.is_none() || exchange.is_websocket
                || exchange.source == TrafficSource::Scanner
                || !path_matches_prefix(&exchange.path, &node.path)
                || !seen.insert((exchange.path.clone(), exchange.query.clone())) {
                continue;
            }
            let url = CrawlUrl { path: exchange.path, query: exchange.query, ..seed.clone() };
            if url != seed { additional_seed_urls.push(url.display_url()); }
            if additional_seed_urls.len() > seed_limit { break; }
        }
        if additional_seed_urls.len() > seed_limit || page_len < PAGE_SIZE { break; }
    }
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let job = rt.quickscan.start_job(
        Arc::clone(&rt.store), rt.proxy_ctx.events.clone(), StartQuickScanRequest {
            project_id: pid.clone(), target: seed.display_url(),
            branch_path_prefix: Some(node.path.clone()), additional_seed_urls,
            include_subdomains: false, max_pages: body.max_pages,
            max_audit_requests: body.max_audit_requests, max_depth: body.max_depth,
            concurrency: 4, delay_ms: 0, mode: body.mode, engine: body.engine,
            allow_state_changing: body.allow_state_changing,
            audit_level: body.audit_level, requests_per_second: body.requests_per_second,
            attribution: attr.clone(), session_id: None, pool_id: None,
        },
    ).map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    rt.record_action(&pid, &attr, "sitemap.crawl.start", "quickscan", &job.id,
        format!("Started Site Map branch crawl on {}", node.id),
        serde_json::json!({ "node_id": node.id, "mode": job.mode,
            "max_pages": job.max_pages, "max_depth": job.max_depth, "engine": job.engine,
            "audit_level": job.audit_level, "requests_per_second": job.requests_per_second,
            "allow_state_changing": job.allow_state_changing,
        }));
    Ok(Json(job))
}

async fn start_site_map_audit(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<StartSiteMapAuditReq>,
) -> Result<Json<QuickScanJobRecord>, ApiErr> {
    let tree = compute_site_map(&rt, &pid, &SiteMapOptions::default())?;
    let node = find_site_map_node(&tree.roots, &body.node_id)
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "Site Map node not found"))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let job = rt
        .quickscan
        .start_selected_audit(
            Arc::clone(&rt.store),
            rt.proxy_ctx.events.clone(),
            StartSelectedAuditRequest {
                project_id: pid.clone(),
                target: SelectedAuditTarget {
                    node_id: node.id.clone(),
                    kind: node.kind,
                    scheme: node.scheme.clone(),
                    host: node.host.clone(),
                    port: node.port,
                    path: node.path.clone(),
                },
                audit_level: body.audit_level,
                max_audit_items: body.max_audit_items,
                max_audit_requests: body.max_audit_requests,
                requests_per_second: body.requests_per_second,
                allow_state_changing: body.allow_state_changing,
                attribution: attr.clone(),
            },
        )
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    rt.record_action(
        &pid,
        &attr,
        "sitemap.audit.start",
        "quickscan",
        &job.id,
        format!("Started selected {:?} audit on {}", job.audit_level, node.id),
        serde_json::json!({
            "node_id": node.id,
            "audit_level": job.audit_level,
            "max_audit_items": job.max_audit_items,
            "max_audit_requests": job.max_audit_requests,
            "requests_per_second": job.requests_per_second,
            "allow_state_changing": job.allow_state_changing,
            "audit_items_total": job.audit_items_total,
        }),
    );
    Ok(Json(job))
}

async fn export_site_map_artifact(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    Query(q): Query<SiteMapQuery>,
    headers: HeaderMap,
) -> Result<Json<ScanArtifactEnvelope>, ApiErr> {
    let tree = compute_site_map(
        &rt,
        &pid,
        &SiteMapOptions {
            in_scope_only: q.in_scope_only.unwrap_or(false),
            host_filter: q.host,
        },
    )?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let payload = serde_json::to_value(&tree)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let envelope = ScanArtifactEnvelope::build(
        "endpoint_graph",
        rt.identity.node_id.clone(),
        pid,
        &attr,
        false,
        now_ms(),
        payload,
    );
    Ok(Json(envelope))
}

async fn get_exchange(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, eid)): Path<(String, String)>,
) -> Result<Json<spidertron_store::ExchangeDetail>, ApiErr> {
    let detail = rt
        .store
        .get_exchange(&pid, &eid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "exchange not found"))?;
    Ok(Json(detail))
}

#[derive(Deserialize)]
struct AnnotateExchangeReq {
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    notes: String,
}

async fn annotate_exchange(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, eid)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<AnnotateExchangeReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    rt.store
        .update_exchange_annotation(&pid, &eid, &body.tags, &body.notes)
        .map_err(|e| err_resp(StatusCode::NOT_FOUND, e.to_string()))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "exchange.annotate",
        "exchange",
        &eid,
        format!("Updated tags/notes on exchange {eid}"),
        serde_json::json!({ "tags": body.tags }),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn export_exchange_artifact(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, eid)): Path<(String, String)>,
) -> Result<Json<ScanArtifactEnvelope>, ApiErr> {
    let detail = rt
        .store
        .get_exchange(&pid, &eid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "exchange not found"))?;

    let attr = detail.summary.attribution();
    let payload = serde_json::json!({
        "scheme": detail.summary.scheme,
        "host": detail.summary.host,
        "port": detail.summary.port,
        "method": detail.summary.method,
        "path": detail.summary.path,
        "query": detail.summary.query,
        "status_code": detail.summary.status_code,
        "req_raw_base64": detail.req_raw_base64,
        "resp_raw_base64": detail.resp_raw_base64,
    });
    let envelope = ScanArtifactEnvelope::build(
        "http_exchange",
        rt.identity.node_id.clone(),
        pid,
        &attr,
        false,
        detail.summary.created_at_ms,
        payload,
    );
    Ok(Json(envelope))
}

// --- WebSockets ---

#[derive(Deserialize, Default)]
struct WsFramesQuery {
    httpql: Option<String>,
}

async fn list_ws_frames(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, eid)): Path<(String, String)>,
    Query(q): Query<WsFramesQuery>,
) -> Result<Json<Vec<spidertron_store::WsFrameRecord>>, ApiErr> {
    let compiled = match q.httpql.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(expr) => Some(
            parse_httpql(expr)
                .map_err(|e| typed_err(StatusCode::BAD_REQUEST, "invalid_httpql", e.to_string()))?,
        ),
        None => None,
    };
    let mut frames = rt
        .store
        .list_ws_frames(&pid, &eid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if let Some(ref query) = compiled {
        frames.retain(|f| {
            let v = WsFrameView {
                direction: f.direction.as_str(),
                opcode: f.opcode,
                payload_len: f.payload_raw.len() as i64,
                payload_text: &f.payload_text,
                masked: f.direction == WsDirection::ClientToServer,
                actor_name: &f.actor_name,
                task_id: f.task_id.as_deref(),
            };
            query.matches_ws(&v)
        });
    }
    Ok(Json(frames))
}

#[derive(Deserialize)]
struct InjectWsReq {
    #[serde(default = "default_c2s")]
    direction: String,
    #[serde(default = "default_text_opcode")]
    opcode: u8,
    payload_text: Option<String>,
    payload_base64: Option<String>,
}

fn default_c2s() -> String {
    "client_to_server".into()
}
fn default_text_opcode() -> u8 {
    1
}

async fn inject_ws_frame(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, eid)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<InjectWsReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let payload = if let Some(b64) = body.payload_base64 {
        STANDARD
            .decode(b64)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("invalid base64: {e}")))?
    } else {
        body.payload_text.unwrap_or_default().into_bytes()
    };
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let direction = WsDirection::parse(&body.direction);
    rt.proxy_ctx
        .ws_registry
        .inject(
            &eid,
            InjectedWsFrame {
                direction,
                opcode: body.opcode,
                payload: payload.clone(),
                attribution: attr.clone(),
            },
        )
        .map_err(|e| err_resp(StatusCode::CONFLICT, e))?;

    rt.record_action(
        &pid,
        &attr,
        "ws.inject",
        "exchange",
        &eid,
        format!("Injected WebSocket frame ({} bytes)", payload.len()),
        serde_json::json!({ "direction": direction, "opcode": body.opcode }),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

// --- Intercept ---

async fn get_intercept_config(State(rt): State<Arc<NodeRuntime>>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "enabled": rt.proxy_ctx.intercept.is_enabled(),
        "intercept_responses": rt.proxy_ctx.intercept.intercept_responses(),
        "scope_only": rt.proxy_ctx.intercept.scope_only(),
    }))
}

#[derive(Deserialize)]
struct SetInterceptReq {
    enabled: bool,
    intercept_responses: Option<bool>,
    scope_only: Option<bool>,
}

async fn set_intercept_config(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
    Json(body): Json<SetInterceptReq>,
) -> Json<serde_json::Value> {
    rt.proxy_ctx
        .intercept
        .set_config(body.enabled, body.intercept_responses, body.scope_only);
    let pid = rt.proxy_ctx.current_project_id();
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "intercept.toggle",
        "intercept",
        "global",
        format!("Set intercept enabled={}", body.enabled),
        serde_json::json!({
            "enabled": body.enabled,
            "intercept_responses": rt.proxy_ctx.intercept.intercept_responses(),
            "scope_only": rt.proxy_ctx.intercept.scope_only()
        }),
    );
    Json(serde_json::json!({
        "enabled": rt.proxy_ctx.intercept.is_enabled(),
        "intercept_responses": rt.proxy_ctx.intercept.intercept_responses(),
        "scope_only": rt.proxy_ctx.intercept.scope_only(),
    }))
}

async fn list_pending_intercept(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Json<Vec<spidertron_proxy::PendingInterceptView>> {
    Json(rt.proxy_ctx.intercept.list_pending(&pid))
}

#[derive(Deserialize)]
struct ForwardInterceptReq {
    raw_text: Option<String>,
    raw_base64: Option<String>,
    #[serde(default = "default_true")]
    auto_content_length: bool,
}

fn default_true() -> bool {
    true
}

async fn forward_intercept(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<ForwardInterceptReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let edited = if let Some(b64) = body.raw_base64 {
        Some(
            STANDARD
                .decode(b64)
                .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("invalid base64: {e}")))?,
        )
    } else {
        body.raw_text.map(|t| t.into_bytes())
    };
    rt.proxy_ctx
        .intercept
        .forward(&id, edited.clone(), body.auto_content_length)
        .map_err(|e| err_resp(StatusCode::NOT_FOUND, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "intercept.forward",
        "intercept",
        &id,
        format!("Forwarded intercepted item {id}"),
        serde_json::json!({ "edited": edited.is_some(), "auto_content_length": body.auto_content_length }),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn drop_intercept(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    rt.proxy_ctx
        .intercept
        .drop_item(&id)
        .map_err(|e| err_resp(StatusCode::NOT_FOUND, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "intercept.drop",
        "intercept",
        &id,
        format!("Dropped intercepted item {id}"),
        serde_json::json!({}),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

// --- Replay (Repeater) ---

async fn list_replay_sessions(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Result<Json<Vec<ReplaySession>>, ApiErr> {
    let items = rt
        .store
        .list_replay_sessions(&pid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(items))
}

#[derive(Deserialize)]
struct SaveReplaySessionReq {
    name: String,
    target_host: String,
    target_port: u16,
    #[serde(default)]
    use_tls: bool,
    raw_request_text: Option<String>,
    raw_request_base64: Option<String>,
    #[serde(default = "default_true")]
    auto_content_length: bool,
    source_exchange_id: Option<String>,
}

async fn create_replay_session(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<SaveReplaySessionReq>,
) -> Result<Json<ReplaySession>, ApiErr> {
    let raw = decode_raw_input(body.raw_request_base64, body.raw_request_text)?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let now = now_ms();
    let sess = ReplaySession {
        id: new_id(),
        project_id: pid.clone(),
        name: if body.name.trim().is_empty() {
            format!("Replay {}", body.target_host)
        } else {
            body.name
        },
        target_host: body.target_host,
        target_port: body.target_port,
        use_tls: body.use_tls,
        raw_request_base64: STANDARD.encode(&raw),
        raw_request_text: String::from_utf8_lossy(&raw).to_string(),
        raw_request: raw,
        auto_content_length: body.auto_content_length,
        source_exchange_id: body.source_exchange_id,
        actor_name: attr.actor_name.clone(),
        actor_kind: attr.actor_kind.clone(),
        task_id: attr.task_id.clone(),
        created_at_ms: now,
        updated_at_ms: now,
    };
    let saved = rt
        .store
        .create_replay_session(&sess)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    rt.record_action(
        &pid,
        &attr,
        "replay.create_session",
        "replay_session",
        &saved.id,
        format!("Created replay tab '{}'", saved.name),
        serde_json::json!({ "target": format!("{}:{}", saved.target_host, saved.target_port) }),
    );
    Ok(Json(saved))
}

async fn update_replay_session(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, sid)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<SaveReplaySessionReq>,
) -> Result<Json<ReplaySession>, ApiErr> {
    let mut existing = rt
        .store
        .get_replay_session(&pid, &sid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "replay session not found"))?;
    let raw = decode_raw_input(body.raw_request_base64, body.raw_request_text)?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    existing.name = body.name;
    existing.target_host = body.target_host;
    existing.target_port = body.target_port;
    existing.use_tls = body.use_tls;
    existing.raw_request_base64 = STANDARD.encode(&raw);
    existing.raw_request_text = String::from_utf8_lossy(&raw).to_string();
    existing.raw_request = raw;
    existing.auto_content_length = body.auto_content_length;
    existing.task_id = attr.task_id;
    let saved = rt
        .store
        .update_replay_session(&existing)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(saved))
}

async fn delete_replay_session(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, sid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    rt.store
        .delete_replay_session(&pid, &sid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "replay.delete_session",
        "replay_session",
        &sid,
        format!("Deleted replay tab {sid}"),
        serde_json::json!({}),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize, Default)]
struct SendReplayOverride {
    target_host: Option<String>,
    target_port: Option<u16>,
    use_tls: Option<bool>,
    raw_request_text: Option<String>,
    raw_request_base64: Option<String>,
    auto_content_length: Option<bool>,
    connect_ip: Option<String>,
    sni_override: Option<String>,
    #[serde(default)]
    protocol: ProtocolOverride,
    #[serde(default)]
    raw_h2_headers: Option<Vec<(String, String)>>,
    #[serde(default)]
    session_id: Option<String>,
}

async fn send_replay_session(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, sid)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<SendReplayOverride>,
) -> Result<Json<ReplayEntry>, ApiErr> {
    let mut sess = rt
        .store
        .get_replay_session(&pid, &sid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "replay session not found"))?;

    if let Some(h) = body.target_host {
        sess.target_host = h;
    }
    if let Some(p) = body.target_port {
        sess.target_port = p;
    }
    if let Some(t) = body.use_tls {
        sess.use_tls = t;
    }
    if let Some(acl) = body.auto_content_length {
        sess.auto_content_length = acl;
    }
    if body.raw_request_base64.is_some() || body.raw_request_text.is_some() {
        let raw = decode_raw_input(body.raw_request_base64, body.raw_request_text)?;
        sess.raw_request_base64 = STANDARD.encode(&raw);
        sess.raw_request_text = String::from_utf8_lossy(&raw).to_string();
        sess.raw_request = raw;
    }
    let _ = rt.store.update_replay_session(&sess);

    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let outcome = send_raw_request(
        Arc::clone(&rt.store),
        rt.proxy_ctx.events.clone(),
        ReplayRequestParams {
            project_id: pid.clone(),
            target_host: sess.target_host.clone(),
            target_port: sess.target_port,
            use_tls: sess.use_tls,
            raw_request: sess.raw_request.clone(),
            auto_content_length: sess.auto_content_length,
            source: TrafficSource::Replay,
            attribution: attr.clone(),
            parent_exchange_id: sess.source_exchange_id.clone(),
            run_passive: true,
            connect_ip: body.connect_ip,
            sni_override: body.sni_override,
            protocol: body.protocol,
            raw_h2_headers: body.raw_h2_headers,
            session_id: body.session_id,
            protected_fields: Vec::new(),
        },
    )
    .await;

    let entry = ReplayEntry {
        id: new_id(),
        project_id: pid.clone(),
        session_id: sid.clone(),
        exchange_id: outcome.exchange.id.clone(),
        raw_request_text: String::from_utf8_lossy(&outcome.raw_request).to_string(),
        raw_response_text: String::from_utf8_lossy(&outcome.raw_response).to_string(),
        raw_request_base64: STANDARD.encode(&outcome.raw_request),
        raw_response_base64: STANDARD.encode(&outcome.raw_response),
        status_code: outcome.exchange.status_code,
        duration_ms: outcome.exchange.duration_ms,
        actor_name: attr.actor_name.clone(),
        actor_kind: attr.actor_kind.clone(),
        task_id: attr.task_id.clone(),
        created_at_ms: now_ms(),
    };
    let saved = rt
        .store
        .insert_replay_entry(&entry)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    rt.record_action(
        &pid,
        &attr,
        "replay.send",
        "exchange",
        &outcome.exchange.id,
        format!(
            "Replayed {} {}:{}{} -> {:?}",
            outcome.exchange.method,
            sess.target_host,
            sess.target_port,
            outcome.exchange.path,
            outcome.exchange.status_code
        ),
        serde_json::json!({
            "session_id": sid,
            "exchange_id": outcome.exchange.id,
            "duration_ms": outcome.exchange.duration_ms,
            "error": outcome.error_text
        }),
    );

    Ok(Json(saved))
}

async fn list_replay_entries(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, sid)): Path<(String, String)>,
) -> Result<Json<Vec<ReplayEntry>>, ApiErr> {
    let items = rt
        .store
        .list_replay_entries(&pid, &sid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(items))
}

#[derive(Deserialize)]
struct OneShotReplayReq {
    target_host: String,
    target_port: u16,
    #[serde(default)]
    use_tls: bool,
    raw_request_text: Option<String>,
    raw_request_base64: Option<String>,
    #[serde(default = "default_true")]
    auto_content_length: bool,
    parent_exchange_id: Option<String>,
    source: Option<String>,
    #[serde(default)]
    connect_ip: Option<String>,
    #[serde(default)]
    sni_override: Option<String>,
    #[serde(default)]
    protocol: ProtocolOverride,
    #[serde(default)]
    raw_h2_headers: Option<Vec<(String, String)>>,
    #[serde(default)]
    session_id: Option<String>,
}

async fn replay_oneshot(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<OneShotReplayReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let raw = decode_raw_input(body.raw_request_base64, body.raw_request_text)?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let source = body
        .source
        .as_deref()
        .map(TrafficSource::parse)
        .unwrap_or(TrafficSource::Cli);

    let outcome = send_raw_request(
        Arc::clone(&rt.store),
        rt.proxy_ctx.events.clone(),
        ReplayRequestParams {
            project_id: pid.clone(),
            target_host: body.target_host.clone(),
            target_port: body.target_port,
            use_tls: body.use_tls,
            raw_request: raw,
            auto_content_length: body.auto_content_length,
            source,
            attribution: attr.clone(),
            parent_exchange_id: body.parent_exchange_id,
            run_passive: true,
            connect_ip: body.connect_ip,
            sni_override: body.sni_override,
            protocol: body.protocol,
            raw_h2_headers: body.raw_h2_headers,
            session_id: body.session_id,
            protected_fields: Vec::new(),
        },
    )
    .await;

    rt.record_action(
        &pid,
        &attr,
        "replay.oneshot",
        "exchange",
        &outcome.exchange.id,
        format!(
            "Sent raw request to {}:{} -> {:?}",
            body.target_host, body.target_port, outcome.exchange.status_code
        ),
        serde_json::json!({ "duration_ms": outcome.exchange.duration_ms }),
    );

    Ok(Json(serde_json::json!({
        "exchange": outcome.exchange,
        "raw_request_text": String::from_utf8_lossy(&outcome.raw_request),
        "raw_response_text": String::from_utf8_lossy(&outcome.raw_response),
        "raw_response_base64": STANDARD.encode(&outcome.raw_response),
        "error_text": outcome.error_text
    })))
}

/// Forge the Bearer JWT in one captured HTTP/1 request, then replay it to the original target.
/// The API response and audit row contain only source/result IDs and metadata, never key or JWT.
const JWT_REPLAY_MAX_KEY_BYTES: usize = 64 * 1024;
const JWT_REPLAY_MAX_KEY_B64: usize = ((JWT_REPLAY_MAX_KEY_BYTES + 2) / 3) * 4;
const JWT_REPLAY_MAX_TOKEN_BYTES: usize = 256 * 1024;
const JWT_REPLAY_MAX_EDIT_ITEMS: usize = 64;
const JWT_REPLAY_MAX_EDIT_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
struct CapturedJwtReplayReq {
    source_exchange_id: String,
    alg: String,
    key_base64: Option<String>,
    key_name: Option<String>,
    #[serde(default)]
    set: Vec<String>,
    #[serde(default)]
    unset: Vec<String>,
    #[serde(default)]
    header_set: Vec<String>,
    header_json: Option<String>,
    payload_json: Option<String>,
    #[serde(default)]
    keep_alg: bool,
}

#[derive(Deserialize)]
struct ImportCapturedJwtKeyReq {
    source_exchange_id: String,
    name: String,
}

async fn import_captured_jwt_key(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<ImportCapturedJwtKeyReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if body.source_exchange_id.len() > 128 || body.name.is_empty() || body.name.len() > 64 {
        return Err(err_resp(StatusCode::BAD_REQUEST, "captured signing-key input is invalid"));
    }
    let detail = rt.store.get_exchange(&pid, &body.source_exchange_id)
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "could not read captured exchange"))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "source exchange not found in this project"))?;
    if detail.summary.truncated || detail.resp_raw.len() > 1024 * 1024 || detail.resp_raw.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "captured response is absent, truncated or too large"));
    }
    let (_, body_start, _) = find_header_end(&detail.resp_raw)
        .ok_or_else(|| err_resp(StatusCode::BAD_REQUEST, "captured response has no complete headers"))?;
    let decoded = inspected_body_view_bounded(&detail.resp_raw, &detail.resp_headers, body_start, 512 * 1024)
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "captured response encoding is unsupported"))?;
    if decoded.decoding_failed || decoded.truncated {
        return Err(err_resp(StatusCode::BAD_REQUEST, "captured response body is incomplete"));
    }
    let key = jwt_forge::extract_rsa_private_pem(&decoded.bytes)
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "captured response has no single usable RSA private key"))?;
    save_captured_jwt_key(rt.store.as_ref(), &pid, &body.name, &key)
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "could not save captured signing key; check its name or choose another"))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(&pid, &attr, "jwt.key_import", "exchange", &body.source_exchange_id,
        "Saved captured RSA private key as a redacted project secret",
        serde_json::json!({ "source_exchange_id": body.source_exchange_id, "key_name": body.name }));
    Ok(Json(serde_json::json!({ "source_exchange_id": detail.summary.id, "name": body.name })))
}

async fn replay_captured_jwt(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CapturedJwtReplayReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let edits = body.set.iter().chain(&body.unset).chain(&body.header_set);
    if body.source_exchange_id.len() > 128
        || body.alg.len() > 32
        || body.key_base64.as_ref().is_some_and(|key| key.len() > JWT_REPLAY_MAX_KEY_B64)
        || body.key_name.as_ref().is_some_and(|name| name.len() > 64)
        || body.set.len() + body.unset.len() + body.header_set.len() > JWT_REPLAY_MAX_EDIT_ITEMS
        || edits.map(|part| part.len()).sum::<usize>() > JWT_REPLAY_MAX_EDIT_BYTES
        || body.header_json.as_ref().is_some_and(|text| text.len() > JWT_REPLAY_MAX_EDIT_BYTES)
        || body.payload_json.as_ref().is_some_and(|text| text.len() > JWT_REPLAY_MAX_EDIT_BYTES)
    {
        return Err(err_resp(StatusCode::BAD_REQUEST, "JWT replay input exceeds its size limit"));
    }
    if body.key_base64.is_some() && body.key_name.is_some() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "choose either a key file or a saved project key"));
    }
    let detail = rt
        .store
        .get_exchange(&pid, &body.source_exchange_id)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "source exchange not found in this project"))?;
    if detail.summary.truncated || detail.summary.is_websocket || detail.summary.http_version != "HTTP/1.1" {
        return Err(err_resp(StatusCode::BAD_REQUEST, "source must be a complete HTTP/1.1 request"));
    }
    let use_tls = match detail.summary.scheme.as_str() {
        "https" => true,
        "http" => false,
        _ => return Err(err_resp(StatusCode::BAD_REQUEST, "source scheme must be HTTP or HTTPS")),
    };
    let range = jwt_forge::bearer_token_range(&detail.req_raw)
        .map_err(|reason| err_resp(StatusCode::BAD_REQUEST, reason))?;
    if range.len() > JWT_REPLAY_MAX_TOKEN_BYTES {
        return Err(err_resp(StatusCode::BAD_REQUEST, "captured Bearer token exceeds the size limit"));
    }
    let token = std::str::from_utf8(&detail.req_raw[range.clone()])
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "the captured Bearer token is malformed"))?;
    let key = if let Some(name) = body.key_name.as_deref() {
        Some(captured_jwt_key(rt.store.as_ref(), &pid, name)
            .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "saved project signing key not found or invalid"))?)
    } else {
        body.key_base64.as_deref()
            .map(|encoded| STANDARD.decode(encoded).map_err(|_| err_resp(StatusCode::BAD_REQUEST, "key_base64 is invalid")))
            .transpose()?
    };
    if key.as_ref().is_some_and(|bytes| bytes.len() > JWT_REPLAY_MAX_KEY_BYTES) {
        return Err(err_resp(StatusCode::BAD_REQUEST, "JWT replay key exceeds the size limit"));
    }
    let mode = SignMode::from_alg(&body.alg, key)
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "invalid signing mode or missing key"))?;
    let mut edits = Vec::new();
    for spec in &body.header_set {
        edits.push(JwtEdit::parse_set(JwtPart::Header, spec)
            .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "invalid header_set path=value edit"))?);
    }
    for spec in &body.set {
        edits.push(JwtEdit::parse_set(JwtPart::Payload, spec)
            .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "invalid set path=value edit"))?);
    }
    for path in &body.unset {
        edits.push(JwtEdit::Delete { part: JwtPart::Payload, path: path.clone() });
    }
    let result = jwt_forge::forge(
        &ForgeRequest {
            token: token.to_string(),
            header_json: body.header_json,
            payload_json: body.payload_json,
            edits,
            keep_alg: body.keep_alg,
        },
        &mode,
    )
    .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "JWT edit or signing failed"))?;
    let raw_request = jwt_forge::replace_bearer_token(&detail.req_raw, range, &result.token);
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let outcome = send_raw_request(
        Arc::clone(&rt.store),
        rt.proxy_ctx.events.clone(),
        ReplayRequestParams {
            project_id: pid.clone(),
            target_host: detail.summary.host.clone(),
            target_port: detail.summary.port,
            use_tls,
            raw_request,
            auto_content_length: false,
            source: TrafficSource::Replay,
            attribution: attr.clone(),
            parent_exchange_id: Some(body.source_exchange_id.clone()),
            run_passive: true,
            connect_ip: None,
            sni_override: None,
            protocol: ProtocolOverride::Http1,
            raw_h2_headers: None,
            session_id: None,
            protected_fields: Vec::new(),
        },
    )
    .await;
    rt.record_action(
        &pid,
        &attr,
        "replay.jwt_forge",
        "exchange",
        &outcome.exchange.id,
        format!("Forged captured JWT and replayed exchange {}", body.source_exchange_id),
        serde_json::json!({
            "source_exchange_id": body.source_exchange_id,
            "alg": result.alg.clone(),
            "header_changed": result.header_changed,
            "payload_changed": result.payload_changed,
        }),
    );
    Ok(Json(serde_json::json!({
        "source_exchange_id": detail.summary.id,
        "replay_exchange_id": outcome.exchange.id,
        "status_code": outcome.exchange.status_code,
        "attempt_state": outcome.exchange.attempt_state,
        "alg": result.alg,
        "header_changed": result.header_changed,
        "payload_changed": result.payload_changed,
    })))
}

// --- Scope & Match/Replace ---

async fn list_scope_rules(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Result<Json<Vec<ScopeRule>>, ApiErr> {
    let rules = rt
        .store
        .list_scope_rules(&pid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(rules))
}

#[derive(Deserialize)]
struct UpsertScopeReq {
    id: Option<String>,
    rule_type: String,
    scheme: Option<String>,
    host_pattern: String,
    port: Option<u16>,
    path_pattern: Option<String>,
    #[serde(default)]
    is_regex: bool,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    priority: i32,
}

async fn upsert_scope_rule(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<UpsertScopeReq>,
) -> Result<Json<ScopeRule>, ApiErr> {
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let rule = ScopeRule {
        id: body.id.unwrap_or_else(new_id),
        project_id: pid.clone(),
        rule_type: ScopeRuleType::parse(&body.rule_type),
        scheme: body.scheme.filter(|s| !s.trim().is_empty()),
        host_pattern: body.host_pattern,
        port: body.port,
        path_pattern: body.path_pattern.filter(|s| !s.trim().is_empty()),
        is_regex: body.is_regex,
        enabled: body.enabled,
        priority: body.priority,
    };
    let saved = rt
        .store
        .upsert_scope_rule(&rule, &attr.actor_name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    rt.record_action(
        &pid,
        &attr,
        "scope.upsert",
        "scope_rule",
        &saved.id,
        format!("Saved {:?} scope rule '{}'", saved.rule_type, saved.host_pattern),
        serde_json::json!({ "host_pattern": saved.host_pattern, "enabled": saved.enabled }),
    );
    Ok(Json(saved))
}

async fn delete_scope_rule(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, rid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    rt.store
        .delete_scope_rule(&pid, &rid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "scope.delete",
        "scope_rule",
        &rid,
        format!("Deleted scope rule {rid}"),
        serde_json::json!({}),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn list_rewrite_rules(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Result<Json<Vec<RewriteRule>>, ApiErr> {
    let rules = rt
        .store
        .list_rewrite_rules(&pid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(rules))
}

#[derive(Deserialize)]
struct UpsertRewriteReq {
    id: Option<String>,
    name: String,
    direction: String,
    target: String,
    match_pattern: String,
    replace_value: String,
    #[serde(default)]
    is_regex: bool,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    priority: i32,
}

async fn upsert_rewrite_rule(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<UpsertRewriteReq>,
) -> Result<Json<RewriteRule>, ApiErr> {
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let rule = RewriteRule {
        id: body.id.unwrap_or_else(new_id),
        project_id: pid.clone(),
        name: body.name,
        direction: RewriteDirection::parse(&body.direction),
        target: RewriteTarget::parse(&body.target),
        match_pattern: body.match_pattern,
        replace_value: body.replace_value,
        is_regex: body.is_regex,
        enabled: body.enabled,
        priority: body.priority,
    };
    let saved = rt
        .store
        .upsert_rewrite_rule(&rule, &attr.actor_name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    rt.record_action(
        &pid,
        &attr,
        "rewrite.upsert",
        "rewrite_rule",
        &saved.id,
        format!("Saved match/replace rule '{}'", saved.name),
        serde_json::json!({ "direction": saved.direction, "target": saved.target }),
    );
    Ok(Json(saved))
}

async fn delete_rewrite_rule(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, rid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    rt.store
        .delete_rewrite_rule(&pid, &rid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "rewrite.delete",
        "rewrite_rule",
        &rid,
        format!("Deleted match/replace rule {rid}"),
        serde_json::json!({}),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

// --- Decoder, Inspector & Comparer (PAR-05) ---

#[derive(Deserialize)]
struct DecoderReq {
    input_text: Option<String>,
    input_base64: Option<String>,
    ops: Vec<CodecOp>,
}

async fn apply_decoder(
    Json(body): Json<DecoderReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let input = decode_raw_input(body.input_base64, body.input_text)?;
    let steps = apply_pipeline(&input, &body.ops)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({ "steps": steps })))
}

#[derive(Deserialize)]
struct SmartDecodeReq {
    input_text: Option<String>,
    input_base64: Option<String>,
    #[serde(default = "default_smart_depth")]
    max_depth: usize,
    #[serde(default)]
    max_bytes: Option<usize>,
}

fn default_smart_depth() -> usize {
    8
}

async fn smart_decode_handler(
    Json(body): Json<SmartDecodeReq>,
) -> Result<Json<spidertron_core::codec::SmartDecodeResult>, ApiErr> {
    let input = decode_raw_input(body.input_base64, body.input_text)?;
    let limit = body
        .max_bytes
        .unwrap_or(DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES)
        .min(DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES);
    Ok(Json(smart_decode(&input, body.max_depth, limit)))
}

#[derive(Deserialize)]
struct ReencodeReq {
    input_text: Option<String>,
    input_base64: Option<String>,
    encode_ops: Vec<CodecOp>,
}

async fn reencode_handler(
    Json(body): Json<ReencodeReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let input = decode_raw_input(body.input_base64, body.input_text)?;
    let out = reencode_layers(&input, &body.encode_ops, DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "output_base64": STANDARD.encode(&out),
        "output_text": String::from_utf8_lossy(&out),
        "byte_len": out.len(),
    })))
}

#[derive(Deserialize)]
struct InspectorParseReq {
    raw_base64: Option<String>,
    raw_text: Option<String>,
    project_id: Option<String>,
    exchange_id: Option<String>,
    #[serde(default = "default_part_request")]
    part: String,
    #[serde(default)]
    max_decoded_bytes: Option<usize>,
}

fn default_part_request() -> String {
    "request".to_string()
}

fn load_exchange_part(
    rt: &NodeRuntime,
    project_id: &str,
    exchange_id: &str,
    part: &str,
) -> Result<Vec<u8>, ApiErr> {
    let ex = rt
        .store
        .get_exchange(project_id, exchange_id)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, format!("exchange '{exchange_id}' not found")))?;
    let bytes = match part.to_ascii_lowercase().as_str() {
        "response" | "resp" => ex.resp_raw,
        "request_original" | "req_original" => {
            if ex.req_original_raw.is_empty() {
                ex.req_raw
            } else {
                ex.req_original_raw
            }
        }
        "response_original" | "resp_original" => {
            if ex.resp_original_raw.is_empty() {
                ex.resp_raw
            } else {
                ex.resp_original_raw
            }
        }
        _ => ex.req_raw,
    };
    Ok(bytes)
}

async fn inspector_parse_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Json(body): Json<InspectorParseReq>,
) -> Result<Json<InspectedMessage>, ApiErr> {
    let raw = if let Some(ref eid) = body.exchange_id {
        let pid = body
            .project_id
            .clone()
            .unwrap_or_else(|| rt.proxy_ctx.current_project_id());
        load_exchange_part(&rt, &pid, eid, &body.part)?
    } else {
        decode_raw_input(body.raw_base64, body.raw_text)?
    };
    let limit = body
        .max_decoded_bytes
        .unwrap_or(DEFAULT_MAX_DECODED_BYTES)
        .min(DEFAULT_MAX_DECODED_BYTES);
    Ok(Json(inspect_http_message(&raw, limit)))
}

#[derive(Deserialize)]
struct InspectorEditReq {
    raw_base64: Option<String>,
    raw_text: Option<String>,
    #[serde(flatten)]
    edit: SpanEditRequest,
}

async fn inspector_edit_handler(
    Json(body): Json<InspectorEditReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let raw = decode_raw_input(body.raw_base64, body.raw_text)?;
    let res = apply_span_edit(&raw, &body.edit)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "raw_base64": res.raw_base64,
        "raw_text": res.raw_text,
        "byte_len": res.raw_bytes.len(),
        "edited_span": res.edited_span,
        "transforms": res.transforms,
    })))
}

#[derive(Deserialize)]
struct CompareApiReq {
    project_id: Option<String>,
    left_exchange_id: Option<String>,
    right_exchange_id: Option<String>,
    #[serde(default = "default_part_response")]
    part: String,
    left_base64: Option<String>,
    left_text: Option<String>,
    right_base64: Option<String>,
    right_text: Option<String>,
    #[serde(default)]
    mode: DiffMode,
    #[serde(default)]
    mask: MaskConfig,
}

fn default_part_response() -> String {
    "response".to_string()
}

async fn compare_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Json(body): Json<CompareApiReq>,
) -> Result<Json<CompareResult>, ApiErr> {
    let pid = body
        .project_id
        .clone()
        .unwrap_or_else(|| rt.proxy_ctx.current_project_id());
    let left = if let Some(ref lid) = body.left_exchange_id {
        load_exchange_part(&rt, &pid, lid, &body.part)?
    } else {
        decode_raw_input(body.left_base64, body.left_text)?
    };
    let right = if let Some(ref rid) = body.right_exchange_id {
        load_exchange_part(&rt, &pid, rid, &body.part)?
    } else {
        decode_raw_input(body.right_base64, body.right_text)?
    };
    Ok(Json(compare_messages(&left, &right, body.mode, &body.mask)))
}

// --- Automate / Fuzzer ---

async fn list_fuzz_jobs(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Result<Json<Vec<spidertron_store::FuzzJobRecord>>, ApiErr> {
    let jobs = rt
        .store
        .list_fuzz_jobs(&pid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(jobs))
}

#[derive(Deserialize)]
struct StartFuzzApiReq {
    #[serde(default)]
    name: String,
    target_host: String,
    target_port: u16,
    #[serde(default)]
    use_tls: bool,
    attack_mode: AttackMode,
    template_text: Option<String>,
    template_base64: Option<String>,
    #[serde(default)]
    payload_sets: Vec<Vec<String>>,
    #[serde(default)]
    payload_specs: Vec<PayloadSetSpec>,
    #[serde(default)]
    extract_columns: Vec<FuzzExtractColumn>,
    #[serde(default)]
    grep_pattern: String,
    #[serde(default = "default_concurrency")]
    concurrency: u32,
    #[serde(default)]
    delay_ms: u64,
    #[serde(default = "default_true")]
    auto_content_length: bool,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    pool_id: Option<String>,
    #[serde(default)]
    require_in_scope: bool,
}

fn default_concurrency() -> u32 {
    4
}

async fn start_fuzz_job(
    State(rt): State<Arc<NodeRuntime>>,
    Extension(auth): Extension<AuthContext>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<StartFuzzApiReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let tpl = decode_raw_input(body.template_base64, body.template_text)?;
    let idem_key = idempotency_cache_key(&headers, &auth, &pid, "fuzz.start");
    let req_hash = hash_token_sha256(&format!(
        "{}:{}:{}:{:?}:{}:{:?}:{}:{}:{}:{}",
        body.target_host,
        body.target_port,
        body.use_tls,
        body.attack_mode,
        STANDARD.encode(&tpl),
        body.payload_sets,
        body.grep_pattern,
        body.concurrency,
        body.delay_ms,
        body.require_in_scope
    ));
    if let Some(ref k) = idem_key {
        let guard = rt.idempotency.lock().unwrap();
        match guard.lookup(k, &req_hash) {
            Ok(Some(cached)) => return Ok(Json(cached)),
            Err(conflict) => return Err(typed_err(StatusCode::CONFLICT, "idempotency_conflict", conflict)),
            Ok(None) => {}
        }
    }

    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let job = rt
        .automate
        .start_job_with_specs(
            Arc::clone(&rt.store),
            rt.proxy_ctx.events.clone(),
            StartFuzzRequest {
                project_id: pid.clone(),
                name: body.name,
                target_host: body.target_host.clone(),
                target_port: body.target_port,
                use_tls: body.use_tls,
                attack_mode: body.attack_mode,
                template_raw: tpl,
                payload_sets: body.payload_sets,
                grep_pattern: body.grep_pattern,
                concurrency: body.concurrency,
                delay_ms: body.delay_ms,
                auto_content_length: body.auto_content_length,
                attribution: attr.clone(),
                session_id: body.session_id,
                pool_id: body.pool_id,
                require_in_scope: body.require_in_scope,
            },
            body.payload_specs,
            body.extract_columns,
        )
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;

    rt.record_action(
        &pid,
        &attr,
        "automate.start",
        "fuzz_job",
        &job.id,
        format!(
            "Started {:?} fuzz job '{}' ({} requests) against {}:{}",
            job.attack_mode, job.name, job.total_requests, job.target_host, job.target_port
        ),
        serde_json::json!({ "total_requests": job.total_requests }),
    );
    let val = serde_json::to_value(&job)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if let Some(k) = idem_key {
        rt.idempotency.lock().unwrap().insert(k, req_hash, val.clone());
    }
    Ok(Json(val))
}

async fn get_resource_pools(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Json<Vec<ResourcePoolConfig>> {
    Json(load_project_pools(rt.store.as_ref(), &pid))
}

async fn put_resource_pools(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(pools): Json<Vec<ResourcePoolConfig>>,
) -> Result<Json<Vec<ResourcePoolConfig>>, ApiErr> {
    save_project_pools(rt.store.as_ref(), &pid, &pools)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "pools.update",
        "project",
        &pid,
        format!("Updated {} resource pool(s)", pools.len()),
        serde_json::json!({ "count": pools.len() }),
    );
    Ok(Json(load_project_pools(rt.store.as_ref(), &pid)))
}

async fn get_resource_pool_stats(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Json<Vec<PoolStats>> {
    Json(global_pool_manager().stats_for_project(rt.store.as_ref(), &pid))
}

async fn get_fuzz_checkpoint_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path((_pid, jid)): Path<(String, String)>,
) -> Result<Json<FuzzCheckpoint>, ApiErr> {
    load_fuzz_checkpoint(rt.store.as_ref(), &jid)
        .map(Json)
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, format!("checkpoint for {jid} not found")))
}

#[derive(Deserialize)]
struct ResumeInterruptedReq {
    #[serde(default)]
    allow_non_idempotent: bool,
}

async fn resume_interrupted_fuzz_job(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, jid)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<ResumeInterruptedReq>,
) -> Result<Json<spidertron_store::FuzzJobRecord>, ApiErr> {
    let job = rt
        .automate
        .resume_interrupted_job(
            Arc::clone(&rt.store),
            rt.proxy_ctx.events.clone(),
            &pid,
            &jid,
            body.allow_non_idempotent,
        )
        .map_err(|e| err_resp(StatusCode::CONFLICT, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "automate.resume_interrupted",
        "fuzz_job",
        &jid,
        format!(
            "Resumed interrupted fuzz job {jid} (allow_non_idempotent={})",
            body.allow_non_idempotent
        ),
        serde_json::json!({ "allow_non_idempotent": body.allow_non_idempotent }),
    );
    Ok(Json(job))
}

#[derive(Deserialize)]
struct ReassignPoolReq {
    pool_id: Option<String>,
}

async fn reassign_fuzz_job_pool(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, jid)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<ReassignPoolReq>,
) -> Result<Json<FuzzCheckpoint>, ApiErr> {
    let cp = rt
        .automate
        .reassign_pool(rt.store.as_ref(), &pid, &jid, body.pool_id.clone())
        .map_err(|e| err_resp(StatusCode::NOT_FOUND, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "automate.reassign_pool",
        "fuzz_job",
        &jid,
        format!("Reassigned fuzz job {jid} to pool {:?}", cp.pool_id),
        serde_json::json!({ "pool_id": cp.pool_id }),
    );
    Ok(Json(cp))
}

async fn list_fuzz_results(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, jid)): Path<(String, String)>,
) -> Result<Json<Vec<spidertron_store::FuzzResultRecord>>, ApiErr> {
    let items = rt
        .store
        .list_fuzz_results(&pid, &jid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(items))
}

async fn pause_fuzz_job(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, jid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    rt.automate
        .pause(&jid)
        .map_err(|e| err_resp(StatusCode::NOT_FOUND, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(&pid, &attr, "automate.pause", "fuzz_job", &jid, format!("Paused fuzz job {jid}"), serde_json::json!({}));
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn resume_fuzz_job(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, jid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    rt.automate
        .resume(&jid)
        .map_err(|e| err_resp(StatusCode::NOT_FOUND, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(&pid, &attr, "automate.resume", "fuzz_job", &jid, format!("Resumed fuzz job {jid}"), serde_json::json!({}));
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn cancel_fuzz_job(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, jid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    rt.automate
        .cancel(&jid)
        .map_err(|e| err_resp(StatusCode::NOT_FOUND, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(&pid, &attr, "automate.cancel", "fuzz_job", &jid, format!("Cancelled fuzz job {jid}"), serde_json::json!({}));
    Ok(Json(serde_json::json!({ "ok": true })))
}

// --- Scanner & Findings ---

#[derive(Deserialize, Default)]
struct FindingsQuery {
    scheme: Option<String>,
    host_exact: Option<String>,
    port: Option<u16>,
    path_prefix: Option<String>,
    before_created_at_ms: Option<i64>,
    before_id: Option<String>,
    limit: Option<usize>,
}

async fn list_findings(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    Query(q): Query<FindingsQuery>,
) -> Result<Json<Vec<spidertron_store::FindingRecord>>, ApiErr> {
    let has_branch = q.scheme.is_some() || q.host_exact.is_some() || q.port.is_some() || q.path_prefix.is_some();
    if has_branch {
        let (Some(scheme), Some(host), Some(port), Some(path_prefix)) =
            (q.scheme, q.host_exact, q.port, q.path_prefix) else {
                return Err(err_resp(StatusCode::BAD_REQUEST, "scheme, host_exact, port, and path_prefix are required together"));
            };
        if scheme.trim().is_empty() || host.trim().is_empty() || !path_prefix.starts_with('/') {
            return Err(err_resp(StatusCode::BAD_REQUEST, "invalid Site Map findings origin or path"));
        }
        if q.before_created_at_ms.is_some() != q.before_id.is_some() {
            return Err(err_resp(StatusCode::BAD_REQUEST, "before_created_at_ms and before_id are required together"));
        }
        let limit = q.limit.unwrap_or(100);
        if !(1..=250).contains(&limit) {
            return Err(err_resp(StatusCode::BAD_REQUEST, "findings page limit must be between 1 and 250"));
        }
        let before = q.before_created_at_ms.zip(q.before_id.as_deref());
        let items = rt.store.list_site_map_findings_page(
            &pid, &scheme, &host, port, &path_prefix, before, limit,
        ).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        return Ok(Json(items));
    }
    if q.before_created_at_ms.is_some() || q.before_id.is_some() || q.limit.is_some() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "Site Map findings pagination requires an origin and path"));
    }
    let items = rt
        .store
        .list_findings(&pid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(items))
}

#[derive(Deserialize)]
struct AgentSurfaceQuery {
    kind: Option<String>,
    contains: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

/// The application as an automated agent needs it: one row per method and path shape.
async fn agent_surface_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    Query(q): Query<AgentSurfaceQuery>,
) -> Result<Json<crate::agent_surface::SurfacePage>, ApiErr> {
    use crate::agent_surface::{agent_surface, request_body_parameters, SurfaceKind};
    use spidertron_core::attribution::TrafficSource;
    const MAX_EXCHANGES: usize = 20_000;
    const MAX_BODY_READS: usize = 200;
    const MAX_SCRIPTS: usize = 20;
    const MAX_SCRIPT_BYTES: usize = 4 * 1024 * 1024;
    let kind = match q.kind.as_deref() {
        None | Some("") => None,
        Some("api") => Some(SurfaceKind::Api),
        Some("page") => Some(SurfaceKind::Page),
        Some("fallback") => Some(SurfaceKind::Fallback),
        Some("asset") => Some(SurfaceKind::Asset),
        Some(_) => return Err(err_resp(StatusCode::BAD_REQUEST, "kind must be api, page, fallback, or asset")),
    };
    let limit = q.limit.unwrap_or(40);
    if !(1..=200).contains(&limit) {
        return Err(err_resp(StatusCode::BAD_REQUEST, "limit must be between 1 and 200"));
    }
    let offset = q.offset.unwrap_or(0);
    let contains = q.contains;
    let store = Arc::clone(&rt.store);
    tokio::task::spawn_blocking(move || {
        let mut exchanges = Vec::new();
        let mut before = None;
        let mut more = false;
        loop {
            let page = store.list_project_exchange_summaries_page(&pid, before, 1000)?;
            let Some(last) = page.last() else { break; };
            before = Some(last.sequence_num);
            let full = page.len() == 1000;
            exchanges.extend(page);
            if !full { break; }
            if exchanges.len() >= MAX_EXCHANGES { more = true; break; }
        }
        let mut bodies = std::collections::HashMap::new();
        for summary in &exchanges {
            let probe = matches!(summary.source, TrafficSource::Scanner | TrafficSource::Automate);
            let has_body = !matches!(summary.method.as_str(), "GET" | "HEAD" | "OPTIONS") && summary.req_len > 0;
            if has_body && !probe && bodies.len() < MAX_BODY_READS {
                if let Some(detail) = store.get_exchange(&pid, &summary.id)? {
                    bodies.insert(summary.id.clone(), request_body_parameters(&detail.req_raw));
                }
            }
        }
        let mut declared = Vec::new();
        for id in crate::agent_surface::script_exchange_ids(&exchanges, MAX_SCRIPTS) {
            if let Some(detail) = store.get_exchange(&pid, &id)? {
                if let Ok(parsed) = spidertron_core::http::parse_raw_response(&detail.resp_raw) {
                    let offset = spidertron_core::http::find_header_end(&detail.resp_raw).map(|(_, o, _)| o).unwrap_or(detail.resp_raw.len());
                    let body = spidertron_core::http::decoded_body_view_bounded(&detail.resp_raw, &parsed.headers, offset, MAX_SCRIPT_BYTES);
                    declared.extend(spidertron_core::crawl::extract_js_endpoint_calls(&String::from_utf8_lossy(&body.bytes), 400));
                }
            }
        }
        let total = if more { exchanges.len() + 1 } else { exchanges.len() };
        Ok::<_, spidertron_store::StoreError>(agent_surface(&exchanges, total, &bodies, &declared, kind, contains.as_deref(), offset, limit))
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map(Json)
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

#[derive(Deserialize)]
struct AgentFindingsQuery {
    actionability: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

/// Findings in the shape an automated agent can act on: typed, deduplicated, exploit leads first.
async fn list_agent_findings(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    Query(q): Query<AgentFindingsQuery>,
) -> Result<Json<crate::agent_findings::AgentFindingsPage>, ApiErr> {
    use crate::agent_findings::Actionability;
    let filter = match q.actionability.as_deref() {
        None | Some("") => None,
        Some("exploit_lead") => Some(Actionability::ExploitLead),
        Some("exposure") => Some(Actionability::Exposure),
        Some("hardening") => Some(Actionability::Hardening),
        Some(_) => return Err(err_resp(StatusCode::BAD_REQUEST, "actionability must be exploit_lead, exposure, or hardening")),
    };
    let limit = q.limit.unwrap_or(20);
    if !(1..=100).contains(&limit) {
        return Err(err_resp(StatusCode::BAD_REQUEST, "limit must be between 1 and 100"));
    }
    let offset = q.offset.unwrap_or(0);
    let store = Arc::clone(&rt.store);
    tokio::task::spawn_blocking(move || {
        let findings = store.list_findings(&pid)?;
        let mut wanted: std::collections::HashSet<&str> = findings.iter().filter_map(|f| f.exchange_id.as_deref()).collect();
        let mut targets = std::collections::HashMap::new();
        let mut before = None;
        // Newest first, in bounded pages, until every linked exchange is resolved.
        for _ in 0..50 {
            if wanted.is_empty() { break; }
            let page = store.list_project_exchange_summaries_page(&pid, before, 1000)?;
            let Some(last) = page.last() else { break; };
            before = Some(last.sequence_num);
            for summary in &page {
                if wanted.remove(summary.id.as_str()) {
                    targets.insert(summary.id.clone(), (summary.method.clone(), summary.path.clone()));
                }
            }
            if page.len() < 1000 { break; }
        }
        Ok::<_, spidertron_store::StoreError>(crate::agent_findings::agent_findings(&findings, &targets, filter, offset, limit))
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map(Json)
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

#[derive(Deserialize)]
struct UpdateFindingStatusReq {
    status: String,
}

async fn update_finding_status(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, fid)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<UpdateFindingStatusReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    rt.store
        .update_finding_status(&pid, &fid, &body.status)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "finding.status",
        "finding",
        &fid,
        format!("Marked finding {fid} as {}", body.status),
        serde_json::json!({ "status": body.status }),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize)]
struct TriggerActiveScanReq {
    exchange_id: String,
    #[serde(default)]
    allow_state_changing: bool,
}

async fn get_scanner_checks() -> Json<spidertron_proxy::ActiveCheckCatalog> {
    Json(spidertron_proxy::active_check_catalog())
}

async fn trigger_active_scan(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<TriggerActiveScanReq>,
) -> Result<Json<spidertron_proxy::ActiveScanSummary>, ApiErr> {
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let summary = run_active_scan(
        Arc::clone(&rt.store),
        rt.proxy_ctx.events.clone(),
        ActiveScanRequest {
            project_id: pid.clone(),
            exchange_id: body.exchange_id.clone(),
            attribution: attr.clone(),
            allow_state_changing: body.allow_state_changing,
        },
    )
    .await
    .map_err(|e| err_resp(StatusCode::FORBIDDEN, e))?;

    rt.record_action(
        &pid,
        &attr,
        "scanner.active_scan",
        "exchange",
        &body.exchange_id,
        format!(
            "Ran active scan on exchange {} ({} probes, {} findings)",
            body.exchange_id,
            summary.probes_sent,
            summary.findings.len()
        ),
        serde_json::json!({ "probes_sent": summary.probes_sent, "findings": summary.findings.len(), "allow_state_changing": body.allow_state_changing }),
    );
    Ok(Json(summary))
}

#[derive(Deserialize)]
struct SqlUnionReq {
    exchange_id: String,
    #[serde(default)]
    parameter: Option<String>,
    #[serde(default)]
    max_probes: Option<usize>,
    #[serde(default)]
    read_schema: bool,
}

/// Explicit, bounded confirmation on one recorded GET; not part of any audit profile.
async fn trigger_sql_union_confirmation(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<SqlUnionReq>,
) -> Result<Json<spidertron_proxy::SqlUnionReport>, ApiErr> {
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let report = spidertron_proxy::run_sql_union_confirmation(
        Arc::clone(&rt.store),
        rt.proxy_ctx.events.clone(),
        spidertron_proxy::SqlUnionRequest {
            project_id: pid.clone(),
            exchange_id: body.exchange_id.clone(),
            parameter: body.parameter.clone(),
            max_probes: body.max_probes,
            read_schema: body.read_schema,
            attribution: attr.clone(),
        },
    )
    .await
    .map_err(|e| err_resp(if e.contains("not found") { StatusCode::NOT_FOUND } else { StatusCode::FORBIDDEN }, e))?;
    rt.record_action(
        &pid,
        &attr,
        "scanner.sql_union_confirmation",
        "exchange",
        &body.exchange_id,
        format!("Ran SQL UNION confirmation on exchange {} ({} probes, {:?})", body.exchange_id, report.probes_sent, report.status),
        serde_json::json!({ "probes_sent": report.probes_sent, "status": report.status, "column_count": report.column_count,
            "read_schema": body.read_schema, "schema_tables": report.schema.as_ref().map(|schema| schema.tables.len()) }),
    );
    Ok(Json(report))
}

// --- Quickscan (Domain -> Auto-Scope -> Crawl -> Basic Checks) ---

#[derive(Deserialize)]
struct QuickScanListQuery {
    recent: Option<usize>,
}

async fn list_quickscans(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    Query(query): Query<QuickScanListQuery>,
) -> Result<Json<Vec<QuickScanJobRecord>>, ApiErr> {
    let jobs = match query.recent {
        None => rt.quickscan.saved_jobs(&pid),
        Some(count @ 1..=100) => rt.quickscan.recent_jobs(&pid, count),
        Some(_) => return Err(err_resp(StatusCode::BAD_REQUEST, "recent must be between 1 and 100")),
    };
    jobs.map(Json).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))
}

#[derive(Deserialize)]
struct CrawlPageQuery {
    after: Option<i64>,
    limit: Option<usize>,
}

async fn list_crawl_depth_pages(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, jid, depth)): Path<(String, String, u32)>,
    Query(query): Query<CrawlPageQuery>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let after = query.after.unwrap_or(0);
    let limit = query.limit.unwrap_or(50);
    if after < 0 || !(1..=100).contains(&limit) {
        return Err(err_resp(StatusCode::BAD_REQUEST, "after must be nonnegative and limit must be 1–100"));
    }
    let job = rt.quickscan.saved_job(&pid, &jid).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "quickscan job not found"))?;
    if job.status == "running" || job.indexed_pages_by_depth.is_none() {
        return Err(err_resp(StatusCode::CONFLICT, "this job has no finished crawl page index"));
    }
    let captured = job.pages_by_depth.get(depth as usize)
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "no navigation depth recorded"))?;
    let mut pages = rt.store.list_crawl_captures(&pid, &jid, depth, after, limit + 1)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let more = pages.len() > limit;
    pages.truncate(limit);
    let next_after = pages.last().filter(|_| more).map(|page| page.sequence_num);
    Ok(Json(serde_json::json!({ "captured": captured, "pages": pages, "next_after": next_after })))
}

async fn get_quickscan(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, jid)): Path<(String, String)>,
) -> Result<Json<QuickScanJobRecord>, ApiErr> {
    rt.quickscan
        .saved_job(&pid, &jid).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .map(Json)
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "quickscan job not found"))
}

#[derive(Deserialize)]
struct StartQuickScanApiReq {
    target: String,
    #[serde(default)]
    include_subdomains: bool,
    #[serde(default = "default_qs_max_pages")]
    max_pages: u32,
    #[serde(default = "default_qs_max_audit_requests")]
    max_audit_requests: u32,
    #[serde(default = "default_qs_max_depth")]
    max_depth: u32,
    #[serde(default = "default_qs_concurrency")]
    concurrency: u32,
    #[serde(default)]
    delay_ms: u64,
    #[serde(default)]
    mode: QuickScanMode,
    #[serde(default)]
    engine: CrawlEngine,
    #[serde(default)]
    allow_state_changing: bool,
    #[serde(default)]
    audit_level: AuditLevel,
    #[serde(default)]
    requests_per_second: Option<f64>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    pool_id: Option<String>,
}

fn default_qs_max_pages() -> u32 {
    0
}

fn default_qs_max_audit_requests() -> u32 {
    spidertron_proxy::quickscan::DEFAULT_AUDIT_REQUEST_LIMIT
}

fn default_qs_max_depth() -> u32 {
    3
}

fn default_qs_concurrency() -> u32 {
    4
}

async fn start_quickscan(
    State(rt): State<Arc<NodeRuntime>>,
    Extension(auth): Extension<AuthContext>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<StartQuickScanApiReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let idem_key = idempotency_cache_key(&headers, &auth, &pid, "quickscan.start");
    let req_hash = hash_token_sha256(&format!(
        "{}:{}:{}:{}:{}:{}:{}:{:?}:{:?}:{:?}:{:?}:{:?}:{:?}:{:?}",
        body.target,
        body.include_subdomains,
        body.max_pages,
        body.max_audit_requests,
        body.max_depth,
        body.concurrency,
        body.delay_ms,
        body.session_id,
        body.pool_id,
        body.mode,
        body.engine,
        body.allow_state_changing,
        body.audit_level,
        body.requests_per_second
    ));
    if let Some(ref k) = idem_key {
        let guard = rt.idempotency.lock().unwrap();
        match guard.lookup(k, &req_hash) {
            Ok(Some(cached)) => return Ok(Json(cached)),
            Err(conflict) => return Err(typed_err(StatusCode::CONFLICT, "idempotency_conflict", conflict)),
            Ok(None) => {}
        }
    }

    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let job = rt
        .quickscan
        .start_job(
            Arc::clone(&rt.store),
            rt.proxy_ctx.events.clone(),
            StartQuickScanRequest {
                project_id: pid.clone(),
                target: body.target,
                branch_path_prefix: None,
                additional_seed_urls: Vec::new(),
                include_subdomains: body.include_subdomains,
                max_pages: body.max_pages,
                max_audit_requests: body.max_audit_requests,
                max_depth: body.max_depth,
                concurrency: body.concurrency,
                delay_ms: body.delay_ms,
                mode: body.mode,
                engine: body.engine,
                allow_state_changing: body.allow_state_changing,
                audit_level: body.audit_level,
                requests_per_second: body.requests_per_second,
                attribution: attr.clone(),
                session_id: body.session_id,
                pool_id: body.pool_id,
            },
        )
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;

    rt.record_action(
        &pid,
        &attr,
        "quickscan.start",
        "quickscan",
        &job.id,
        format!(
            "Started Quickscan on {} (mode={:?}, engine={:?}, audit_level={:?}, max_pages={}, max_depth={}, max_audit_requests={}, scope_added={})",
            job.seed_url, job.mode, job.engine, job.audit_level, job.max_pages, job.max_depth, job.max_audit_requests, job.scope_added
        ),
        serde_json::json!({
            "target": job.target_input,
            "seed_url": job.seed_url,
            "host": job.host,
            "scope_added": job.scope_added,
            "scope_rule_ids": job.scope_rule_ids,
            "max_pages": job.max_pages,
            "max_audit_requests": job.max_audit_requests,
            "max_depth": job.max_depth,
            "mode": job.mode,
            "engine": job.engine,
            "allow_state_changing": job.allow_state_changing,
            "audit_level": job.audit_level,
            "requests_per_second": job.requests_per_second,
        }),
    );

    let val = serde_json::to_value(&job)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if let Some(k) = idem_key {
        rt.idempotency.lock().unwrap().insert(k, req_hash, val.clone());
    }
    Ok(Json(val))
}

async fn cancel_quickscan(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, jid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<QuickScanJobRecord>, ApiErr> {
    let job = rt
        .quickscan
        .cancel(&pid, &jid)
        .map_err(|e| err_resp(StatusCode::NOT_FOUND, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "quickscan.cancel",
        "quickscan",
        &jid,
        format!("Cancelled Quickscan {jid} ({})", job.host),
        serde_json::json!({ "job_id": jid, "host": job.host }),
    );
    Ok(Json(job))
}

// --- PAR-04: HTTPQL Catalog, Validation, Live Eval, Saved Presets & Capture Policy ---

const META_SAVED_QUERIES_PREFIX: &str = "saved_queries:";
const META_CAPTURE_POLICY_PREFIX: &str = "capture_policy:";

async fn httpql_catalog_handler() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "grammar_version": HTTPQL_GRAMMAR_VERSION,
        "fields": HTTPQL_FIELDS,
        "operators": {
            "string": ["eq", "ne", "cont", "ncont", "like", "nlike", "regex", "nregex", "==", "!="],
            "int": ["eq", "ne", "gt", "gte", "lt", "lte", "==", "!=", ">", ">=", "<", "<="],
            "bool": ["eq", "ne", "==", "!="]
        }
    }))
}

#[derive(Deserialize)]
struct ValidateHttpqlReq {
    query: String,
}

async fn httpql_validate_handler(Json(body): Json<ValidateHttpqlReq>) -> Json<serde_json::Value> {
    match parse_httpql(&body.query) {
        Ok(q) => Json(serde_json::json!({
            "valid": true,
            "grammar_version": HTTPQL_GRAMMAR_VERSION,
            "needs_raw_bodies": q.needs_raw_bodies(),
        })),
        Err(err) => Json(serde_json::json!({
            "valid": false,
            "grammar_version": HTTPQL_GRAMMAR_VERSION,
            "error": err.to_string(),
            "detail": err,
        })),
    }
}

#[derive(Deserialize)]
struct EvalHttpqlReq {
    query: String,
    #[serde(default)]
    exchange_ids: Vec<String>,
}

async fn httpql_eval_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    Json(body): Json<EvalHttpqlReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let compiled = parse_httpql(&body.query)
        .map_err(|e| typed_err(StatusCode::BAD_REQUEST, "invalid_httpql", e.to_string()))?;
    let mut matched = Vec::new();
    for eid in &body.exchange_ids {
        if let Ok(Some(detail)) = rt.store.get_exchange(&pid, eid) {
            let text = compiled.needs_raw_bodies().then(|| spidertron_store::HistoryText {
                req_text: detail.req_text,
                resp_text: detail.resp_text,
                req_headers: detail.req_headers,
                resp_headers: detail.resp_headers,
            });
            if eval_httpql_for_summary(&compiled, &detail.summary, text.as_ref()) {
                matched.push(eid.clone());
            }
        }
    }
    Ok(Json(serde_json::json!({
        "matched_ids": matched,
        "evaluated": body.exchange_ids.len(),
    })))
}

fn load_saved_queries(store: &dyn spidertron_store::ProjectStore, pid: &str) -> Vec<SavedQueryPreset> {
    store
        .get_meta(&format!("{META_SAVED_QUERIES_PREFIX}{pid}"))
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<Vec<SavedQueryPreset>>(&s).ok())
        .unwrap_or_default()
}

fn store_saved_queries(
    store: &dyn spidertron_store::ProjectStore,
    pid: &str,
    items: &[SavedQueryPreset],
) -> Result<(), String> {
    let json = serde_json::to_string(items).map_err(|e| e.to_string())?;
    store
        .set_meta(&format!("{META_SAVED_QUERIES_PREFIX}{pid}"), &json)
        .map_err(|e| e.to_string())
}

async fn list_saved_queries(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Json<Vec<SavedQueryPreset>> {
    Json(load_saved_queries(rt.store.as_ref(), &pid))
}

#[derive(Deserialize)]
struct SaveQueryReq {
    name: String,
    #[serde(default)]
    description: String,
    query: String,
    #[serde(default = "default_query_target")]
    target: String,
}

fn default_query_target() -> String {
    "http".into()
}

async fn save_query_preset(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<SaveQueryReq>,
) -> Result<Json<SavedQueryPreset>, ApiErr> {
    if body.name.trim().is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "query preset name must not be empty"));
    }
    parse_httpql(&body.query)
        .map_err(|e| typed_err(StatusCode::BAD_REQUEST, "invalid_httpql", e.to_string()))?;
    let preset = SavedQueryPreset {
        id: new_id(),
        name: body.name.trim().to_string(),
        description: body.description,
        query: body.query.trim().to_string(),
        target: body.target,
        created_at_ms: now_ms(),
    };
    let mut items = load_saved_queries(rt.store.as_ref(), &pid);
    items.push(preset.clone());
    store_saved_queries(rt.store.as_ref(), &pid, &items)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "query.save",
        "query_preset",
        &preset.id,
        format!("Saved HTTPQL preset '{}'", preset.name),
        serde_json::json!({ "query": preset.query, "target": preset.target }),
    );
    Ok(Json(preset))
}

async fn delete_saved_query(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, qid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let mut items = load_saved_queries(rt.store.as_ref(), &pid);
    let before = items.len();
    items.retain(|q| q.id != qid);
    if items.len() == before {
        return Err(err_resp(StatusCode::NOT_FOUND, format!("query preset '{qid}' not found")));
    }
    store_saved_queries(rt.store.as_ref(), &pid, &items)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "query.delete",
        "query_preset",
        &qid,
        format!("Deleted HTTPQL preset {qid}"),
        serde_json::json!({}),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

fn load_capture_policy(store: &dyn spidertron_store::ProjectStore, pid: &str) -> CapturePolicy {
    store
        .get_meta(&format!("{META_CAPTURE_POLICY_PREFIX}{pid}"))
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<CapturePolicy>(&s).ok())
        .unwrap_or_default()
}

async fn get_capture_policy(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Json<CapturePolicy> {
    Json(load_capture_policy(rt.store.as_ref(), &pid))
}

async fn put_capture_policy(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(policy): Json<CapturePolicy>,
) -> Result<Json<CapturePolicy>, ApiErr> {
    policy
        .validate()
        .map_err(|e| typed_err(StatusCode::BAD_REQUEST, "invalid_capture_policy", e))?;
    let json = serde_json::to_string(&policy)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    rt.store
        .set_meta(&format!("{META_CAPTURE_POLICY_PREFIX}{pid}"), &json)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if pid == rt.proxy_ctx.current_project_id() {
        rt.proxy_ctx.intercept.set_queue_policy(
            policy.max_intercept_queue,
            policy.intercept_timeout_secs,
            policy.queue_overflow_action,
        );
    }
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "capture.update",
        "project",
        &pid,
        format!(
            "Updated capture policy ({} capture rules, {} intercept rules, max_queue={})",
            policy.capture_rules.len(),
            policy.intercept_rules.len(),
            policy.max_intercept_queue
        ),
        serde_json::json!({
            "capture_rules": policy.capture_rules.len(),
            "intercept_rules": policy.intercept_rules.len(),
            "max_intercept_queue": policy.max_intercept_queue,
            "intercept_timeout_secs": policy.intercept_timeout_secs,
        }),
    );
    Ok(Json(policy))
}

// --- PAR-07: Replay Collections, Sequences, Sync Race Groups & cURL ---

#[derive(Deserialize)]
struct CurlImportReq {
    command: String,
}

async fn curl_import_handler(
    Json(body): Json<CurlImportReq>,
) -> Result<Json<spidertron_core::curl::ParsedCurlRequest>, ApiErr> {
    parse_curl_command(&body.command)
        .map(Json)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))
}

#[derive(Deserialize)]
struct CurlExportReq {
    #[serde(default = "default_scheme_http")]
    scheme: String,
    host: String,
    #[serde(default = "default_port_80")]
    port: u16,
    raw_request_base64: Option<String>,
    raw_request_text: Option<String>,
}

fn default_scheme_http() -> String {
    "http".into()
}
fn default_port_80() -> u16 {
    80
}

async fn curl_export_handler(
    Json(body): Json<CurlExportReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let raw = decode_raw_input(body.raw_request_base64, body.raw_request_text)?;
    let cmd = to_curl_command(&body.scheme, &body.host, body.port, &raw)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::json!({ "command": cmd })))
}

async fn list_replay_groups(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Json<Vec<ReplayCollection>> {
    Json(load_replay_collections(rt.store.as_ref(), &pid))
}

async fn upsert_replay_group(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(mut col): Json<ReplayCollection>,
) -> Result<Json<ReplayCollection>, ApiErr> {
    if col.id.trim().is_empty() {
        col.id = new_id();
    }
    col.project_id = pid.clone();
    let now = now_ms();
    if col.created_at_ms == 0 {
        col.created_at_ms = now;
    }
    col.updated_at_ms = now;
    for s in &mut col.steps {
        if s.id.trim().is_empty() {
            s.id = new_id();
        }
    }
    col.validate()
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;

    let mut items = load_replay_collections(rt.store.as_ref(), &pid);
    items.retain(|existing| existing.id != col.id);
    items.push(col.clone());
    save_replay_collections(rt.store.as_ref(), &pid, &items)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "replay_group.save",
        "replay_group",
        &col.id,
        format!(
            "Saved replay group '{}' ({:?}, {} steps)",
            col.name,
            col.execution_mode,
            col.steps.len()
        ),
        serde_json::json!({ "execution_mode": col.execution_mode, "steps": col.steps.len() }),
    );
    Ok(Json(col))
}

async fn delete_replay_group(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, gid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let mut items = load_replay_collections(rt.store.as_ref(), &pid);
    let before = items.len();
    items.retain(|c| c.id != gid);
    if items.len() == before {
        return Err(err_resp(StatusCode::NOT_FOUND, format!("replay group '{gid}' not found")));
    }
    save_replay_collections(rt.store.as_ref(), &pid, &items)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "replay_group.delete",
        "replay_group",
        &gid,
        format!("Deleted replay group {gid}"),
        serde_json::json!({}),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize, Default)]
struct RunReplayGroupReq {
    #[serde(default)]
    session_id: Option<String>,
}

async fn run_replay_group(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, gid)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<RunReplayGroupReq>,
) -> Result<Json<ReplayGroupRunResult>, ApiErr> {
    let items = load_replay_collections(rt.store.as_ref(), &pid);
    let col = items
        .into_iter()
        .find(|c| c.id == gid)
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, format!("replay group '{gid}' not found")))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let run = execute_replay_group(
        Arc::clone(&rt.store),
        rt.proxy_ctx.events.clone(),
        &pid,
        &col,
        attr.clone(),
        body.session_id,
    )
    .await
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;

    rt.record_action(
        &pid,
        &attr,
        "replay_group.run",
        "replay_group",
        &gid,
        format!(
            "Executed replay group '{}' ({:?}, {}/{} steps)",
            col.name, col.execution_mode, run.executed_steps, run.total_steps
        ),
        serde_json::json!({
            "execution_mode": col.execution_mode,
            "executed_steps": run.executed_steps,
            "sync_spread_us": run.sync_spread_us,
        }),
    );
    Ok(Json(run))
}

#[derive(Deserialize)]
struct FuzzPreviewReq {
    attack_mode: AttackMode,
    template_text: Option<String>,
    template_base64: Option<String>,
    payload_specs: Vec<PayloadSetSpec>,
    #[serde(default = "default_concurrency")]
    concurrency: u32,
    #[serde(default = "default_preview_limit")]
    sample_limit: usize,
}

fn default_preview_limit() -> usize {
    10
}

async fn fuzz_preview_handler(
    Json(body): Json<FuzzPreviewReq>,
) -> Result<Json<FuzzWorkloadPreview>, ApiErr> {
    let tpl = decode_raw_input(body.template_base64, body.template_text)?;
    preview_workload(&tpl, body.attack_mode, &body.payload_specs, body.concurrency, body.sample_limit)
        .map(Json)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))
}

async fn get_fuzz_analysis(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, jid)): Path<(String, String)>,
) -> Result<Json<Vec<spidertron_proxy::automate::FuzzResultAnalysisRow>>, ApiErr> {
    spidertron_proxy::automate::build_fuzz_analysis(rt.store.as_ref(), &pid, &jid)
        .map(Json)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))
}

// --- PAR-21: Token Sequencer & JWT/SAML Inspection ---

#[derive(Deserialize)]
struct SequencerAnalyzeReq {
    samples: Vec<String>,
    #[serde(default)]
    decode_mode: TokenDecodeMode,
}

async fn sequencer_analyze_handler(Json(body): Json<SequencerAnalyzeReq>) -> Json<SequencerReport> {
    Json(analyze_tokens(&body.samples, body.decode_mode))
}

#[derive(Deserialize)]
struct SequencerCollectReq {
    target_host: String,
    target_port: u16,
    #[serde(default)]
    use_tls: bool,
    raw_request_text: Option<String>,
    raw_request_base64: Option<String>,
    #[serde(default = "default_seq_count")]
    count: usize,
    extractor: TokenExtractor,
    #[serde(default)]
    decode_mode: TokenDecodeMode,
    #[serde(default)]
    pool_id: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
}

fn default_seq_count() -> usize {
    50
}

async fn sequencer_collect_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<SequencerCollectReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let raw_req = decode_raw_input(body.raw_request_base64, body.raw_request_text)?;
    let count = body.count.clamp(1, 500);
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let scheme = if body.use_tls { "https" } else { "http" };
    let req_path = spidertron_core::http::parse_raw_request(&raw_req)
        .map(|r| r.path)
        .unwrap_or_else(|_| "/".into());

    let mut samples = Vec::with_capacity(count);
    let mut exchange_ids = Vec::with_capacity(count);
    let mut stopped_reason: Option<String> = None;

    for _ in 0..count {
        let _lease = match global_pool_manager()
            .acquire_lease(
                rt.store.as_ref(),
                &pid,
                body.pool_id.as_deref(),
                scheme,
                &body.target_host,
                body.target_port,
                &req_path,
                false,
            )
            .await
        {
            Ok(l) => l,
            Err(reason) => {
                stopped_reason = Some(reason.to_string());
                break;
            }
        };

        let out = send_raw_request(
            Arc::clone(&rt.store),
            rt.proxy_ctx.events.clone(),
            ReplayRequestParams {
                project_id: pid.clone(),
                target_host: body.target_host.clone(),
                target_port: body.target_port,
                use_tls: body.use_tls,
                raw_request: raw_req.clone(),
                auto_content_length: true,
                source: TrafficSource::Automate,
                attribution: attr.clone(),
                parent_exchange_id: None,
                run_passive: false,
                connect_ip: None,
                sni_override: None,
                protocol: Default::default(),
                raw_h2_headers: None,
                session_id: body.session_id.clone(),
                protected_fields: Vec::new(),
            },
        )
        .await;
        exchange_ids.push(out.exchange.id.clone());

        let mut jar = CookieJar::default();
        if let Ok(parsed) = spidertron_core::http::parse_raw_response(&out.raw_response) {
            for h in &parsed.headers {
                if h.name.eq_ignore_ascii_case("set-cookie") {
                    jar.ingest_set_cookie(&h.value, &body.target_host, &req_path, now_ms());
                }
            }
        }
        if let Some(tok) = extract_token_from_response(&out.raw_response, &jar, &body.extractor) {
            samples.push(tok);
        }
    }

    let report = analyze_tokens(&samples, body.decode_mode);
    rt.record_action(
        &pid,
        &attr,
        "sequencer.collect",
        "project",
        &pid,
        format!(
            "Collected {} token samples from {}:{} ({})",
            samples.len(),
            body.target_host,
            body.target_port,
            report.classification
        ),
        serde_json::json!({
            "collected": samples.len(),
            "classification": report.classification,
            "stopped_reason": stopped_reason,
        }),
    );

    Ok(Json(serde_json::json!({
        "samples_collected": samples.len(),
        "exchange_ids": exchange_ids,
        "stopped_reason": stopped_reason,
        "report": report,
    })))
}

#[derive(Deserialize)]
struct JwtInspectReq {
    token: String,
    #[serde(default)]
    hmac_secret: Option<String>,
}

async fn jwt_inspect_handler(Json(body): Json<JwtInspectReq>) -> Json<JwtInspection> {
    Json(inspect_jwt(&body.token, body.hmac_secret.as_deref()))
}

#[derive(Deserialize)]
struct SamlInspectReq {
    input: String,
}

async fn saml_inspect_handler(Json(body): Json<SamlInspectReq>) -> Json<SamlInspection> {
    Json(inspect_saml(&body.input))
}

// --- Offline binary artifact analysis (R4) ---

/// Largest uploaded artifact, before base64.
const ARTIFACT_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Request body limit for the artifact route: the base64 upload plus the other fields.
const ARTIFACT_MAX_REQUEST_BYTES: usize = ARTIFACT_MAX_BYTES / 3 * 4 + 64 * 1024;
/// Largest decoded exchange body analysed.
const ARTIFACT_MAX_EXCHANGE_BODY: usize = 64 * 1024 * 1024;
/// Only a bounded, complete raster response is returned to the desktop for preview.
const ARTIFACT_MAX_PREVIEW_BYTES: usize = 8 * 1024 * 1024;
const ARTIFACT_MAX_PREVIEW_PIXELS: u64 = 16 * 1024 * 1024;

/// Analyses running at once. A KeePass unlock may use 256 MiB for Argon2, so this keeps the
/// worst case bounded.
fn artifact_slots() -> &'static tokio::sync::Semaphore {
    static SLOTS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    SLOTS.get_or_init(|| tokio::sync::Semaphore::new(2))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ArtifactInspectReq {
    /// The artifact bytes, base64.
    #[serde(default)]
    data_base64: Option<String>,
    /// Or a captured exchange of this project.
    #[serde(default)]
    exchange_id: Option<String>,
    /// With `exchange_id`: response-body (default), request-body, response or request.
    #[serde(default)]
    part: Option<String>,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    kdbx_password: Option<String>,
    #[serde(default)]
    kdbx_key_file_base64: Option<String>,
    /// Include KeePass password values, notes and protected fields.
    #[serde(default)]
    reveal_secrets: bool,
    /// Also return printable strings.
    #[serde(default)]
    strings: Option<spidertron_core::artifact::StringsOptions>,
    /// Also return one archive entry (or `@trailing` / `@thumbnail`) as base64.
    #[serde(default)]
    extract_entry: Option<String>,
    /// Return a bounded captured raster body for the desktop preview.
    #[serde(default)]
    preview_image: bool,
}

impl std::fmt::Debug for ArtifactInspectReq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArtifactInspectReq")
            .field("exchange_id", &self.exchange_id)
            .field("kdbx_password", &self.kdbx_password.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

/// Refuses a declared body over the artifact limit before reading any of it. The body limit
/// alone trips only while reading, so a client that declares a huge body and stalls would
/// otherwise hold the connection open.
async fn reject_oversized_artifact_request(req: Request, next: Next) -> Response {
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > ARTIFACT_MAX_REQUEST_BYTES as u64) {
        return err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("the request is larger than {ARTIFACT_MAX_REQUEST_BYTES} bytes; artifacts are limited to {ARTIFACT_MAX_BYTES} bytes"),
        )
        .into_response();
    }
    next.run(req).await
}

/// Standard base64, padded or not, with whitespace ignored.
fn decode_base64_lenient(text: &str) -> Option<Vec<u8>> {
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    let engine = GeneralPurpose::new(&base64::alphabet::STANDARD, GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent));
    let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    engine.decode(compact).ok()
}

/// One part of a captured exchange: a decoded body or a raw message.
fn exchange_part(detail: &spidertron_store::ExchangeDetail, part: &str) -> Result<(Vec<u8>, bool), ApiErr> {
    let (raw, headers) = match part {
        "response-body" | "response" => (&detail.resp_raw, &detail.resp_headers),
        "request-body" | "request" => (&detail.req_raw, &detail.req_headers),
        other => {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                format!("unknown part '{other}'; expected response-body, request-body, response or request"),
            ))
        }
    };
    if part == "response" || part == "request" {
        return Ok((raw.clone(), false));
    }
    let offset = spidertron_core::http::find_header_end(raw).map(|(_, o, _)| o).unwrap_or(raw.len());
    let view = spidertron_core::http::decoded_body_view_bounded(raw, headers, offset, ARTIFACT_MAX_EXCHANGE_BODY);
    let complete = !view.decoding_failed
        && !view.truncated
        && !detail.summary.truncated
        && detail.summary.attempt_state == "completed";
    Ok((view.bytes, complete))
}

fn artifact_preview(kind: &str, mime: &str, bytes: &[u8], complete: bool, dimensions: Option<(u32, u32)>) -> Option<serde_json::Value> {
    if !matches!(kind, "png" | "jpeg" | "gif" | "webp" | "bmp") {
        return None;
    }
    if !complete {
        return Some(serde_json::json!({ "error": "capture or decoding is incomplete" }));
    }
    if bytes.len() > ARTIFACT_MAX_PREVIEW_BYTES {
        return Some(serde_json::json!({ "error": format!("image exceeds the {}-byte preview limit", ARTIFACT_MAX_PREVIEW_BYTES) }));
    }
    let Some((width, height)) = dimensions else {
        return Some(serde_json::json!({ "error": "image dimensions are unavailable" }));
    };
    if width == 0 || height == 0 || u64::from(width) * u64::from(height) > ARTIFACT_MAX_PREVIEW_PIXELS {
        return Some(serde_json::json!({ "error": "image dimensions exceed the preview limit" }));
    }
    Some(serde_json::json!({ "mime": mime, "data_base64": STANDARD.encode(bytes) }))
}

async fn artifact_inspect_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<ArtifactInspectReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    use spidertron_core::artifact::{self, ArtifactLimits, InspectOptions, KdbxCredentials};
    rt.store
        .get_project(&pid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, format!("project '{pid}' not found")))?;
    let part = body.part.as_deref().unwrap_or("response-body").trim().to_ascii_lowercase().replace('_', "-");
    let (bytes, source, hint_name, hint_type, preview_complete) = match (&body.data_base64, &body.exchange_id) {
        (Some(_), Some(_)) | (None, None) => {
            return Err(err_resp(StatusCode::BAD_REQUEST, "give exactly one of data_base64 and exchange_id"));
        }
        (Some(data), None) => {
            if data.len() > ARTIFACT_MAX_BYTES / 3 * 4 + 4 {
                return Err(err_resp(StatusCode::PAYLOAD_TOO_LARGE, format!("the artifact is larger than {ARTIFACT_MAX_BYTES} bytes")));
            }
            let bytes = decode_base64_lenient(data).ok_or_else(|| err_resp(StatusCode::BAD_REQUEST, "data_base64 is not valid base64"))?;
            (bytes, serde_json::json!({ "kind": "upload" }), None, None, false)
        }
        (None, Some(eid)) => {
            let detail = rt
                .store
                .get_exchange(&pid, eid)
                .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "exchange not found"))?;
            let (bytes, complete) = exchange_part(&detail, &part)?;
            let response = part.starts_with("response");
            let name = response
                .then(|| detail.summary.path.rsplit('/').next().unwrap_or("").to_string())
                .filter(|n| !n.is_empty());
            let ctype = (part == "response-body" && !detail.summary.content_type.is_empty()).then(|| detail.summary.content_type.clone());
            (bytes, serde_json::json!({ "kind": "exchange", "exchange_id": eid, "part": part }), name, ctype, complete)
        }
    };
    let key_file = body
        .kdbx_key_file_base64
        .as_deref()
        .map(|k| decode_base64_lenient(k).ok_or_else(|| err_resp(StatusCode::BAD_REQUEST, "kdbx_key_file_base64 is not valid base64")))
        .transpose()?;
    let password = body.kdbx_password.as_ref().map(|p| p.as_bytes().to_vec());
    let unlock_requested = password.is_some() || key_file.is_some();
    let options = InspectOptions {
        filename: body.filename.clone().or(hint_name),
        content_type: body.content_type.clone().or(hint_type),
        kdbx: unlock_requested.then_some(KdbxCredentials { password, key_file }),
        reveal_secrets: body.reveal_secrets,
        limits: ArtifactLimits::default(),
    };
    let strings = body.strings.clone();
    let extract = body.extract_entry.clone();
    let preview_requested = body.preview_image && body.exchange_id.is_some() && part == "response-body";
    let _slot = artifact_slots()
        .acquire()
        .await
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "artifact analysis is unavailable"))?;
    let analysed = tokio::task::spawn_blocking(move || {
        let report = artifact::inspect(&bytes, &options);
        let strings = strings.map(|o| artifact::extract_strings(&bytes, &o));
        let extracted = extract.map(|name| artifact::extract_entry(&bytes, &name, &options.limits));
        let preview = if preview_requested {
            let dimensions = report.image.as_ref().and_then(|image| Some((image.width?, image.height?)));
            artifact_preview(report.detected.kind, report.detected.mime, &bytes, preview_complete, dimensions)
        } else {
            None
        };
        (report, strings, extracted, preview)
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let (report, strings, extracted, preview) = analysed;

    let mut value = serde_json::to_value(&report).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    value["source"] = source.clone();
    if let Some(image) = preview {
        value["preview_image"] = image;
    }
    if let Some(s) = strings {
        value["strings"] = serde_json::to_value(&s).unwrap_or_default();
    }
    if let Some(result) = extracted {
        value["extracted"] = match result {
            Ok(entry) => serde_json::json!({
                "name": entry.name,
                "size": entry.size,
                "detected": entry.detected,
                "crc_ok": entry.crc_ok,
                "data_base64": STANDARD.encode(&entry.bytes),
            }),
            Err(e) => serde_json::json!({ "error": e.to_string() }),
        };
    }
    // The ledger records what was analysed, never a password or a revealed value.
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let kdbx = report.kdbx.as_ref();
    rt.record_action(
        &pid,
        &attr,
        "artifact.inspect",
        if body.exchange_id.is_some() { "exchange" } else { "artifact" },
        body.exchange_id.as_deref().unwrap_or(&report.hashes.sha256),
        format!("Inspected a {}-byte {} artifact", report.size, report.detected.kind),
        serde_json::json!({
            "source": source,
            "size": report.size,
            "sha256": report.hashes.sha256,
            "detected": report.detected.kind,
            "kdbx_unlock_attempted": kdbx.is_some_and(|k| k.unlock_attempted),
            "kdbx_unlocked": kdbx.is_some_and(|k| k.unlocked),
            "secrets_revealed": body.reveal_secrets && kdbx.is_some_and(|k| k.unlocked),
            "extract_entry": body.extract_entry,
        }),
    );
    Ok(Json(value))
}

#[cfg(test)]
mod artifact_preview_tests {
    use super::*;

    #[test]
    fn preview_requires_a_complete_bounded_raster_body() {
        assert!(artifact_preview("zip", "application/zip", b"PK", true, None).is_none());
        assert_eq!(artifact_preview("png", "image/png", b"png", false, Some((1, 1))).unwrap()["error"], "capture or decoding is incomplete");
        assert!(artifact_preview("png", "image/png", &vec![0; ARTIFACT_MAX_PREVIEW_BYTES + 1], true, Some((1, 1))).unwrap()["error"]
            .as_str().unwrap().contains("preview limit"));
        assert_eq!(artifact_preview("png", "image/png", b"png", true, None).unwrap()["error"], "image dimensions are unavailable");
        assert!(artifact_preview("png", "image/png", b"png", true, Some((8192, 8192))).unwrap()["error"]
            .as_str().unwrap().contains("preview limit"));
        let preview = artifact_preview("png", "image/png", b"png", true, Some((1, 1))).unwrap();
        assert_eq!(preview["mime"], "image/png");
        assert_eq!(preview["data_base64"], "cG5n");
    }
}

// --- Upload payload builders (C4) ---

/// Largest payload the builder routes produce.
const BUILD_MAX_BYTES: usize = 32 * 1024 * 1024;

fn build_err(e: spidertron_core::builders::BuildError) -> ApiErr {
    match e {
        spidertron_core::builders::BuildError::TooLarge(_) => err_resp(StatusCode::PAYLOAD_TOO_LARGE, e.to_string()),
        spidertron_core::builders::BuildError::Invalid(_) => err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

/// Builds a multipart/form-data body (and, with `request`, a raw HTTP request around it).
/// Pure byte building: nothing is sent and nothing is stored.
async fn build_multipart_handler(
    Json(spec): Json<spidertron_core::builders::MultipartSpec>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    use spidertron_core::builders::{build_multipart, build_raw_request};
    let built = tokio::task::spawn_blocking(move || -> Result<_, spidertron_core::builders::BuildError> {
        let (parts, options) = spec.resolve(BUILD_MAX_BYTES)?;
        let built = build_multipart(&parts, &options)?;
        let request = spec.request.as_ref().map(|r| build_raw_request(r, Some(&built.content_type), &built.body)).transpose()?;
        Ok((built, request))
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(build_err)?;
    let (built, request) = built;
    let mut value = serde_json::to_value(&built).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    value["body_base64"] = serde_json::json!(STANDARD.encode(&built.body));
    if let Some(r) = request {
        value["request"] = serde_json::to_value(&r).unwrap_or_default();
        value["raw_request_base64"] = serde_json::json!(STANDARD.encode(&r.raw));
    }
    Ok(Json(value))
}

/// Builds a ZIP, tar, tar.gz or gzip file. Pure byte building.
async fn build_archive_handler(
    Json(spec): Json<spidertron_core::builders::ArchiveSpec>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let built = tokio::task::spawn_blocking(move || -> Result<_, spidertron_core::builders::BuildError> {
        let (entries, options) = spec.resolve(BUILD_MAX_BYTES)?;
        spidertron_core::builders::build_archive(&entries, &options)
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(build_err)?;
    let mut value = serde_json::to_value(&built).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    value["data_base64"] = serde_json::json!(STANDARD.encode(&built.data));
    Ok(Json(value))
}

// --- Server-sent events in captured responses (C5) ---

#[derive(Deserialize)]
struct SseQuery {
    #[serde(default)]
    max_events: Option<usize>,
}

/// The events of a captured `text/event-stream` response, interpreted as a browser would.
async fn exchange_sse_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, eid)): Path<(String, String)>,
    Query(q): Query<SseQuery>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    use spidertron_core::sse::{parse_response_event_stream, SseLimits};
    let detail = rt
        .store
        .get_exchange(&pid, &eid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "exchange not found"))?;
    let limits = SseLimits { max_events: q.max_events.unwrap_or(10_000).clamp(1, 100_000), ..SseLimits::default() };
    let raw = detail.resp_raw;
    let report = tokio::task::spawn_blocking(move || parse_response_event_stream(&raw, &limits))
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut value = serde_json::to_value(&report).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    value["exchange_id"] = serde_json::json!(eid);
    // The proxy stops storing a long stream at its body limit and records that here.
    value["capture_truncated"] = serde_json::json!(detail.summary.truncated);
    value["attempt_state"] = serde_json::json!(detail.summary.attempt_state);
    if detail.summary.truncated {
        if let Some(w) = value["warnings"].as_array_mut() {
            w.push(serde_json::json!("the capture was truncated at the body storage limit; later events are missing"));
        }
    }
    Ok(Json(value))
}

// --- PAR-22: Manual Findings, Evidence Collections & Multi-Format Reports ---

const META_FINDING_COLLECTIONS_PREFIX: &str = "finding_collections:";

#[derive(Deserialize)]
struct CreateManualFindingReq {
    title: String,
    #[serde(default = "default_sev_medium")]
    severity: String,
    #[serde(default = "default_cat_manual")]
    category: String,
    #[serde(default = "default_conf_confirmed")]
    confidence: String,
    #[serde(default = "default_rule_manual")]
    rule_id: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    evidence: String,
    #[serde(default)]
    remediation: String,
    #[serde(default)]
    exchange_id: Option<String>,
    #[serde(default = "default_status_open")]
    status: String,
}

fn default_sev_medium() -> String {
    "medium".into()
}
fn default_cat_manual() -> String {
    "manual".into()
}
fn default_conf_confirmed() -> String {
    "confirmed".into()
}
fn default_rule_manual() -> String {
    "manual.finding".into()
}
fn default_status_open() -> String {
    "open".into()
}

async fn create_manual_finding(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateManualFindingReq>,
) -> Result<Json<spidertron_store::FindingRecord>, ApiErr> {
    if body.title.trim().is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "finding title must not be empty"));
    }
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let rec = spidertron_store::FindingRecord {
        id: new_id(),
        project_id: pid.clone(),
        exchange_id: body.exchange_id.filter(|s| !s.trim().is_empty()),
        rule_id: body.rule_id,
        title: body.title.trim().to_string(),
        severity: body.severity.trim().to_ascii_lowercase(),
        category: body.category.trim().to_ascii_lowercase(),
        confidence: body.confidence.trim().to_ascii_lowercase(),
        description: body.description,
        evidence: body.evidence,
        remediation: body.remediation,
        status: body.status,
        actor_name: attr.actor_name.clone(),
        actor_kind: attr.actor_kind.clone(),
        task_id: attr.task_id.clone(),
        created_at_ms: now_ms(),
    };
    let saved = rt
        .store
        .insert_finding(&rec)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = rt
        .proxy_ctx
        .events
        .send(spidertron_proxy::NodeEvent::FindingRecorded(saved.clone()));
    rt.record_action(
        &pid,
        &attr,
        "finding.create",
        "finding",
        &saved.id,
        format!("Created manual {} finding '{}'", saved.severity, saved.title),
        serde_json::json!({ "severity": saved.severity, "rule_id": saved.rule_id }),
    );
    Ok(Json(saved))
}

fn load_finding_collections(
    store: &dyn spidertron_store::ProjectStore,
    pid: &str,
) -> Vec<FindingCollection> {
    store
        .get_meta(&format!("{META_FINDING_COLLECTIONS_PREFIX}{pid}"))
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<Vec<FindingCollection>>(&s).ok())
        .unwrap_or_default()
}

fn save_finding_collections(
    store: &dyn spidertron_store::ProjectStore,
    pid: &str,
    items: &[FindingCollection],
) -> Result<(), String> {
    let json = serde_json::to_string(items).map_err(|e| e.to_string())?;
    store
        .set_meta(&format!("{META_FINDING_COLLECTIONS_PREFIX}{pid}"), &json)
        .map_err(|e| e.to_string())
}

async fn list_finding_collections(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Json<Vec<FindingCollection>> {
    Json(load_finding_collections(rt.store.as_ref(), &pid))
}

async fn upsert_finding_collection(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(mut col): Json<FindingCollection>,
) -> Result<Json<FindingCollection>, ApiErr> {
    if col.name.trim().is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "collection name must not be empty"));
    }
    if col.id.trim().is_empty() {
        col.id = new_id();
    }
    col.project_id = pid.clone();
    if col.created_at_ms == 0 {
        col.created_at_ms = now_ms();
    }
    let mut items = load_finding_collections(rt.store.as_ref(), &pid);
    items.retain(|c| c.id != col.id);
    items.push(col.clone());
    save_finding_collections(rt.store.as_ref(), &pid, &items)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "finding_collection.save",
        "finding_collection",
        &col.id,
        format!("Saved finding collection '{}' ({} findings)", col.name, col.finding_ids.len()),
        serde_json::json!({ "count": col.finding_ids.len() }),
    );
    Ok(Json(col))
}

async fn delete_finding_collection(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, cid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let mut items = load_finding_collections(rt.store.as_ref(), &pid);
    let before = items.len();
    items.retain(|c| c.id != cid);
    if items.len() == before {
        return Err(err_resp(StatusCode::NOT_FOUND, format!("collection '{cid}' not found")));
    }
    save_finding_collections(rt.store.as_ref(), &pid, &items)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "finding_collection.delete",
        "finding_collection",
        &cid,
        format!("Deleted finding collection {cid}"),
        serde_json::json!({}),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize)]
struct ExportReportReq {
    #[serde(default = "default_report_fmt")]
    format: String,
    #[serde(default)]
    finding_ids: Vec<String>,
    #[serde(default)]
    collection_id: Option<String>,
    #[serde(default)]
    include_false_positives: bool,
    #[serde(default)]
    redact: bool,
    #[serde(default)]
    redaction_policy: Option<RedactionPolicy>,
}

fn default_report_fmt() -> String {
    "json".into()
}

async fn export_report_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<ExportReportReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    export_findings_report(rt, pid, headers, body, None)
}

async fn export_scan_report_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, jid)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<ExportReportReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if body.collection_id.is_some() || !body.finding_ids.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "a scan export cannot also select a collection or finding IDs"));
    }
    let job = rt.quickscan.saved_job(&pid, &jid).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "quickscan job not found"))?;
    export_findings_report(rt, pid, headers, body, Some(job))
}

async fn scan_owasp_evidence_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, jid)): Path<(String, String)>,
) -> Result<Json<OwaspEvidence>, ApiErr> {
    let job = rt.quickscan.saved_job(&pid, &jid).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "quickscan job not found"))?;
    let findings = scan_report_findings(&rt, &pid, &job)?;
    let included = findings.iter().filter(|f| f.status != "false_positive");
    Ok(Json(owasp_scan_evidence(&job, included.map(|f| (&f.rule_id, &f.id)))))
}

fn scan_report_findings(rt: &NodeRuntime, pid: &str, job: &QuickScanJobRecord) -> Result<Vec<FindingRecord>, ApiErr> {
    let ids: HashSet<_> = job.passive_check_coverage.iter().flat_map(|row| &row.finding_ids)
        .chain(job.audit_check_coverage.iter().flat_map(|row| &row.finding_ids))
        .collect();
    if ids.len() != job.findings_count as usize {
        return Err(err_resp(StatusCode::CONFLICT,
            format!("scan report links {} of {} new findings", ids.len(), job.findings_count)));
    }
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut findings = rt.store.list_findings(pid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    findings.retain(|f| ids.contains(&f.id));
    if findings.len() != ids.len() {
        return Err(err_resp(StatusCode::CONFLICT,
            format!("project contains {} of {} findings linked by this scan", findings.len(), ids.len())));
    }
    Ok(findings)
}

fn owasp_scan_evidence<'a>(
    job: &QuickScanJobRecord,
    findings: impl Iterator<Item = (&'a String, &'a String)>,
) -> OwaspEvidence {
    use spidertron_proxy::CheckCoverageStatus;

    let mut evidence = OwaspEvidence::default();
    for (rule, id) in findings {
        if let Some(row) = evidence.rule_mut(rule) {
            row.exported_finding_ids.push(id.clone());
        } else {
            evidence.unmapped_findings += 1;
        }
    }
    for check in &job.audit_check_coverage {
        if let Some(row) = evidence.rule_mut(&check.check_id) {
            let counts = row.recorded_checks.get_or_insert_with(Default::default);
            match check.status {
                CheckCoverageStatus::Completed => counts.completed += 1,
                CheckCoverageStatus::Skipped => counts.skipped += 1,
                CheckCoverageStatus::Incomplete => counts.incomplete += 1,
                CheckCoverageStatus::Error => counts.error += 1,
            }
        } else {
            evidence.unmapped_check_entries += 1;
        }
    }
    for analyzer in &job.passive_check_coverage {
        if analyzer.check_id != "passive.security_headers" { continue; }
        if let Some(totals) = &analyzer.header_check_totals {
            for (rule, counts) in totals {
                if let Some(row) = evidence.rule_mut(&format!("passive.{rule}")) {
                    row.header_observations = Some(HeaderObservations {
                        signal: counts.signal, no_signal: counts.no_signal, not_applicable: counts.not_applicable,
                    });
                }
            }
        }
    }
    evidence
}

fn export_findings_report(
    rt: Arc<NodeRuntime>,
    pid: String,
    headers: HeaderMap,
    body: ExportReportReq,
    scan: Option<QuickScanJobRecord>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let fmt = ReportFormat::parse(&body.format)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let project_name = rt
        .store
        .list_projects()
        .ok()
        .and_then(|ps| ps.into_iter().find(|p| p.id == pid).map(|p| p.name))
        .unwrap_or_else(|| pid.clone());

    let mut allowed_ids: Option<std::collections::HashSet<String>> = None;
    if let Some(ref cid) = body.collection_id {
        let cols = load_finding_collections(rt.store.as_ref(), &pid);
        let col = cols
            .into_iter()
            .find(|c| c.id == *cid)
            .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, format!("collection '{cid}' not found")))?;
        allowed_ids = Some(col.finding_ids.into_iter().collect());
    } else if !body.finding_ids.is_empty() {
        allowed_ids = Some(body.finding_ids.iter().cloned().collect());
    }

    let policy = if body.redact || body.redaction_policy.is_some() {
        Some(body.redaction_policy.unwrap_or_default())
    } else {
        None
    };

    let all_findings = if let Some(job) = &scan {
        scan_report_findings(&rt, &pid, job)?
    } else if allowed_ids.as_ref().is_some_and(|ids| ids.is_empty()) {
        Vec::new()
    } else {
        rt.store.list_findings(&pid)
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    };

    let mut items = Vec::new();
    let mut total_redactions = 0usize;

    for f in all_findings {
        if !body.include_false_positives && f.status == "false_positive" {
            continue;
        }
        if let Some(ref set) = allowed_ids {
            if !set.contains(&f.id) {
                continue;
            }
        }
        let snapshot = f.exchange_id.as_deref().and_then(|eid| {
            rt.store.get_exchange(&pid, eid).ok().flatten().map(|ex| {
                build_evidence_snapshot(
                    &ex.summary.id,
                    &ex.summary.scheme,
                    &ex.summary.host,
                    ex.summary.port,
                    &ex.summary.method,
                    &ex.summary.path,
                    &ex.summary.query,
                    ex.summary.status_code,
                    &ex.req_raw,
                    &ex.resp_raw,
                    policy.as_ref(),
                )
                .with_sender(&ex.summary.attribution())
            })
        });
        if let Some(ref snap) = snapshot {
            total_redactions += snap.redactions_applied;
        }
        let (description, evidence) = if let Some(ref pol) = policy {
            let (red_desc, c0) = redact_text(&f.description, pol);
            let (red_ev, c1) = redact_text(&f.evidence, pol);
            total_redactions += c0 + c1;
            (red_desc, red_ev)
        } else {
            (f.description, f.evidence)
        };
        items.push(ReportFindingItem {
            id: f.id,
            rule_id: f.rule_id,
            title: f.title,
            severity: f.severity,
            category: f.category,
            confidence: f.confidence,
            status: f.status,
            cwe_id: None,
            description,
            evidence,
            remediation: f.remediation,
            actor_name: f.actor_name,
            task_id: f.task_id,
            created_at_ms: f.created_at_ms,
            snapshot,
        });
    }

    let bundle = ReportBundle {
        report_schema_version: REPORT_SCHEMA_VERSION.into(),
        generator: "Spidertron".into(),
        generator_version: spidertron_core::build_info::VERSION.into(),
        project_id: pid.clone(),
        project_name: project_name.clone(),
        scan_coverage: scan.as_ref().map(|job| {
            let activity = match (job.operation, job.mode) {
                (QuickScanOperation::SelectedAudit, _) => "selected_audit",
                (_, QuickScanMode::Crawl) => "crawl",
                (_, QuickScanMode::CrawlAndAudit) => "crawl_and_audit",
            };
            let measured_depth = job.operation == QuickScanOperation::Crawl
                && (job.metadata_responses.is_some() || !job.pages_by_depth.is_empty());
            ScanCoverage {
                status: job.status.clone(),
                activity: activity.into(),
                passive_responses_submitted: job.passive_responses_submitted,
                passive_body_coverage: job.passive_check_coverage.iter()
                    .filter_map(|check| check.report_body_coverage()).collect(),
                audit_requests_sent: job.audit_requests_sent,
                page_limit_stop: if job.operation == QuickScanOperation::Crawl && job.status == "incomplete"
                    && job.pages_crawled >= job.max_pages {
                    PageLimitStop::from_saved_reason(&job.error_text, job.max_pages)
                } else {
                    None
                },
                pages_by_depth: measured_depth.then(|| job.pages_by_depth.clone()),
                http_status_counts_by_depth: if measured_depth {
                    job.http_status_counts_by_depth.clone()
                } else {
                    Vec::new()
                },
                navigation_responses_missing: job.navigation_responses_missing,
                metadata_responses_missing: job.metadata_responses_missing,
            }
        }),
        owasp_evidence: scan.as_ref().map(|job| owasp_scan_evidence(job, items.iter().map(|f| (&f.rule_id, &f.id)))),
        scan_job_id: scan.map(|job| job.id),
        generated_at_ms: now_ms(),
        redacted: policy.is_some(),
        total_redactions_applied: total_redactions,
        findings: items,
    };

    let fp = bundle_fingerprint(&bundle);
    let content = render_report(&bundle, fmt);
    let filename = match &bundle.scan_job_id {
        Some(job) => {
            let safe_id = job.replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', "_");
            format!("spidertron-scan-{safe_id}.{}", fmt.extension())
        }
        None => format!("spidertron-report-{}.{}", project_name.replace(' ', "-"), fmt.extension()),
    };
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "report.export",
        if bundle.scan_job_id.is_some() { "quickscan" } else { "project" },
        bundle.scan_job_id.as_deref().unwrap_or(&pid),
        format!(
            "Exported {:?} report ({} findings, redacted={})",
            fmt,
            bundle.findings.len(),
            bundle.redacted
        ),
        serde_json::json!({
            "format": fmt,
            "findings_count": bundle.findings.len(),
            "redacted": bundle.redacted,
            "redactions_applied": total_redactions,
            "bundle_sha256": fp,
        }),
    );

    let mut response = serde_json::json!({
        "format": fmt,
        "content_type": fmt.content_type(),
        "filename": filename,
        "findings_count": bundle.findings.len(),
        "redacted": bundle.redacted,
        "redactions_applied": total_redactions,
        "bundle_sha256": fp,
        "content": content,
    });
    if let Some(coverage) = &bundle.scan_coverage {
        response["scan_coverage"] = serde_json::json!(coverage);
    }
    Ok(Json(response))
}

// --- PAR-26: Project Portability, Versioned Archives, HAR 1.2 & Burp XML Interchange ---

const ARCHIVE_META_PREFIXES: &[&str] = &[
    "saved_queries:",
    "capture_policy:",
    "routing_config:",
    "resource_pools:",
    "replay_groups:",
    "finding_collections:",
    "ws_conversations:",
    "authz_matrices:",
    "workflows:",
];

#[derive(Deserialize, Default)]
struct ExportArchiveReq {
    #[serde(default)]
    redact: bool,
    #[serde(default)]
    redaction_policy: Option<RedactionPolicy>,
    #[serde(default = "default_true_flag")]
    include_exchanges: bool,
    #[serde(default = "default_true_flag")]
    include_ws_frames: bool,
    #[serde(default = "default_true_flag")]
    include_findings: bool,
    #[serde(default = "default_true_flag")]
    include_replay_sessions: bool,
    #[serde(default = "default_true_flag")]
    include_rules_and_configs: bool,
}

fn default_true_flag() -> bool {
    true
}

async fn export_project_archive(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    body_opt: Option<Json<ExportArchiveReq>>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let body = body_opt.map(|j| j.0).unwrap_or_default();
    let project = rt
        .store
        .get_project(&pid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, format!("project '{pid}' not found")))?;

    let policy = if body.redact || body.redaction_policy.is_some() {
        Some(body.redaction_policy.unwrap_or_default())
    } else {
        None
    };
    let mut redactions_applied = 0usize;

    let tasks: Vec<ArchiveTaskItem> = rt
        .store
        .list_tasks(&pid)
        .unwrap_or_default()
        .into_iter()
        .map(|t| ArchiveTaskItem {
            id: t.id,
            title: t.title,
            description: t.description,
            status: t.status,
            assignee: t.assignee,
            external_ref: t.external_ref,
            created_by: t.created_by,
            created_at_ms: t.created_at_ms,
            updated_at_ms: t.updated_at_ms,
        })
        .collect();

    let scope_rules = if body.include_rules_and_configs {
        rt.store.list_scope_rules(&pid).unwrap_or_default()
    } else {
        Vec::new()
    };
    let rewrite_rules = if body.include_rules_and_configs {
        rt.store.list_rewrite_rules(&pid).unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut exchanges = Vec::new();
    let mut ws_frames = Vec::new();
    if body.include_exchanges {
        let mut summaries = rt
            .store
            .list_exchanges(
                &pid,
                &ExchangeFilter {
                    limit: 50_000,
                    ..Default::default()
                },
            )
            .unwrap_or_default();
        summaries.sort_by_key(|s| s.sequence_num);
        for s in summaries {
            if let Ok(Some(d)) = rt.store.get_exchange(&pid, &s.id) {
                let (req_raw, resp_raw, req_orig, resp_orig, notes) = if let Some(ref pol) = policy {
                    let (r1, c1) = redact_raw_http_bytes(&d.req_raw, pol);
                    let (r2, c2) = redact_raw_http_bytes(&d.resp_raw, pol);
                    let (r3, c3) = redact_raw_http_bytes(&d.req_original_raw, pol);
                    let (r4, c4) = redact_raw_http_bytes(&d.resp_original_raw, pol);
                    let (rn, c5) = redact_text(&d.summary.notes, pol);
                    redactions_applied += c1 + c2 + c3 + c4 + c5;
                    (r1, r2, r3, r4, rn)
                } else {
                    (
                        d.req_raw,
                        d.resp_raw,
                        d.req_original_raw,
                        d.resp_original_raw,
                        d.summary.notes,
                    )
                };
                if body.include_ws_frames && d.summary.is_websocket {
                    for f in rt.store.list_ws_frames(&pid, &d.summary.id).unwrap_or_default() {
                        ws_frames.push(ArchiveWsFrameItem {
                            id: f.id,
                            exchange_id: f.exchange_id,
                            frame_index: f.frame_index,
                            direction: f.direction.as_str().to_string(),
                            opcode: f.opcode,
                            fin: f.fin,
                            payload_base64: f.payload_base64,
                            modified: f.modified,
                            dropped: f.dropped,
                            actor_name: f.actor_name,
                            actor_kind: f.actor_kind.as_str().to_string(),
                            task_id: f.task_id,
                            created_at_ms: f.created_at_ms,
                        });
                    }
                }
                exchanges.push(ArchiveExchangeItem {
                    id: d.summary.id,
                    sequence_num: d.summary.sequence_num,
                    scheme: d.summary.scheme,
                    host: d.summary.host,
                    port: d.summary.port,
                    method: d.summary.method,
                    path: d.summary.path,
                    query: d.summary.query,
                    http_version: d.summary.http_version,
                    status_code: d.summary.status_code,
                    content_type: d.summary.content_type,
                    duration_ms: d.summary.duration_ms,
                    req_raw_base64: STANDARD.encode(&req_raw),
                    resp_raw_base64: STANDARD.encode(&resp_raw),
                    req_original_raw_base64: STANDARD.encode(&req_orig),
                    resp_original_raw_base64: STANDARD.encode(&resp_orig),
                    interim_responses_base64: d.interim_responses_base64,
                    source: d.summary.source.as_str().to_string(),
                    actor_name: d.summary.actor_name,
                    actor_kind: d.summary.actor_kind.as_str().to_string(),
                    attribution_basis: d.summary.attribution_basis.as_str().to_string(),
                    task_id: d.summary.task_id,
                    parent_exchange_id: d.summary.parent_exchange_id,
                    in_scope: d.summary.in_scope,
                    intercepted: d.summary.intercepted,
                    modified: d.summary.modified,
                    is_websocket: d.summary.is_websocket,
                    tags: d.summary.tags,
                    notes,
                    error_text: d.summary.error_text,
                    attempt_state: d.summary.attempt_state,
                    failure_stage: d.summary.failure_stage,
                    transforms: d.summary.transforms,
                    truncated: d.summary.truncated,
                    created_at_ms: d.summary.created_at_ms,
                });
            }
        }
    }

    let findings: Vec<ArchiveFindingItem> = if body.include_findings {
        rt.store
            .list_findings(&pid)
            .unwrap_or_default()
            .into_iter()
            .map(|f| {
                let (description, evidence) = if let Some(ref pol) = policy {
                    let (d, c1) = redact_text(&f.description, pol);
                    let (e, c2) = redact_text(&f.evidence, pol);
                    redactions_applied += c1 + c2;
                    (d, e)
                } else {
                    (f.description, f.evidence)
                };
                ArchiveFindingItem {
                    id: f.id,
                    exchange_id: f.exchange_id,
                    rule_id: f.rule_id,
                    title: f.title,
                    severity: f.severity,
                    category: f.category,
                    confidence: f.confidence,
                    description,
                    evidence,
                    remediation: f.remediation,
                    status: f.status,
                    actor_name: f.actor_name,
                    actor_kind: f.actor_kind.as_str().to_string(),
                    task_id: f.task_id,
                    created_at_ms: f.created_at_ms,
                }
            })
            .collect()
    } else {
        Vec::new()
    };

    let replay_sessions: Vec<ArchiveReplaySessionItem> = if body.include_replay_sessions {
        rt.store
            .list_replay_sessions(&pid)
            .unwrap_or_default()
            .into_iter()
            .map(|s| {
                let raw_req = if let Some(ref pol) = policy {
                    let (r, c) = redact_raw_http_bytes(&s.raw_request, pol);
                    redactions_applied += c;
                    r
                } else {
                    s.raw_request
                };
                ArchiveReplaySessionItem {
                    id: s.id,
                    name: s.name,
                    target_host: s.target_host,
                    target_port: s.target_port,
                    use_tls: s.use_tls,
                    raw_request_base64: STANDARD.encode(&raw_req),
                    auto_content_length: s.auto_content_length,
                    source_exchange_id: s.source_exchange_id,
                    actor_name: s.actor_name,
                    actor_kind: s.actor_kind.as_str().to_string(),
                    task_id: s.task_id,
                    created_at_ms: s.created_at_ms,
                    updated_at_ms: s.updated_at_ms,
                }
            })
            .collect()
    } else {
        Vec::new()
    };

    let pending_job_dispositions: Vec<ArchivePendingJobDisposition> = rt
        .store
        .list_fuzz_jobs(&pid)
        .unwrap_or_default()
        .into_iter()
        .filter(|j| j.status != "completed" && j.status != "cancelled")
        .map(|j| ArchivePendingJobDisposition {
            job_id: j.id,
            job_kind: "fuzz".into(),
            original_status: j.status,
            restored_disposition: "interrupted".into(),
        })
        .collect();

    let mut metadata_configs = std::collections::BTreeMap::new();
    if body.include_rules_and_configs {
        for prefix in ARCHIVE_META_PREFIXES {
            let key = format!("{prefix}{pid}");
            if let Ok(Some(raw)) = rt.store.get_meta(&key) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    metadata_configs.insert(prefix.trim_end_matches(':').to_string(), val);
                }
            }
        }
        // Only include session workspace with redacted view when redacted, or full when explicitly unredacted
        let ws = load_session_workspace(rt.store.as_ref(), &pid);
        let ws_val = if policy.is_some() {
            serde_json::to_value(ws.redacted()).ok()
        } else {
            serde_json::to_value(ws).ok()
        };
        if let Some(v) = ws_val {
            metadata_configs.insert("session_workspace".into(), v);
        }
    }

    let payload = ArchivePayload {
        project_id: project.id.clone(),
        project_name: project.name.clone(),
        project_description: project.description,
        created_by: project.created_by,
        exported_at_ms: now_ms(),
        redacted: policy.is_some(),
        redactions_applied,
        tasks,
        scope_rules,
        rewrite_rules,
        exchanges,
        ws_frames,
        findings,
        replay_sessions,
        pending_job_dispositions,
        metadata_configs,
    };

    let archive = SpidertronArchive::seal(payload)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "project.archive_export",
        "project",
        &pid,
        format!(
            "Exported versioned project archive ({} exchanges, {} findings, redacted={})",
            archive.payload.exchanges.len(),
            archive.payload.findings.len(),
            archive.payload.redacted
        ),
        serde_json::json!({
            "content_sha256": archive.content_sha256,
            "redacted": archive.payload.redacted,
            "redactions_applied": archive.payload.redactions_applied,
        }),
    );

    Ok(Json(serde_json::json!({
        "archive_schema_version": archive.archive_schema_version,
        "content_sha256": archive.content_sha256,
        "signature_status": archive.signature_status,
        "redacted": archive.payload.redacted,
        "redactions_applied": archive.payload.redactions_applied,
        "archive": archive,
    })))
}

#[derive(Deserialize)]
struct ImportArchiveReq {
    #[serde(default)]
    archive_json: Option<String>,
    #[serde(default)]
    archive: Option<SpidertronArchive>,
    #[serde(default)]
    target_project_name: Option<String>,
    #[serde(default = "default_conflict_policy")]
    conflict_policy: String,
    #[serde(default)]
    max_bytes: Option<usize>,
}

fn default_conflict_policy() -> String {
    "new_project".into()
}

async fn import_project_archive(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
    Json(body): Json<ImportArchiveReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let limit = body
        .max_bytes
        .unwrap_or(DEFAULT_MAX_ARCHIVE_BYTES)
        .min(DEFAULT_MAX_ARCHIVE_BYTES);
    let archive = if let Some(ref raw_json) = body.archive_json {
        SpidertronArchive::parse_and_verify(raw_json, limit)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?
    } else if let Some(arch) = body.archive {
        arch.verify_integrity()
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
        arch
    } else {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "provide either 'archive_json' or 'archive'",
        ));
    };

    let desired_name = body
        .target_project_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&archive.payload.project_name)
        .to_string();

    let name_exists = rt
        .store
        .get_project_by_name(&desired_name)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .is_some();

    let final_name = if name_exists {
        if body.conflict_policy == "fail" {
            return Err(typed_err(
                StatusCode::CONFLICT,
                "project_conflict",
                format!("project '{desired_name}' already exists (conflict_policy=fail)"),
            ));
        }
        format!("{desired_name} (restored-{})", &new_id()[..8])
    } else {
        desired_name
    };

    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let created_project = rt
        .store
        .create_project(&final_name, &archive.payload.project_description, &attr.actor_name)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let new_pid = created_project.id.clone();

    // Remap internal foreign keys cleanly so restored project is completely isolated from the source project
    let mut task_id_map = std::collections::HashMap::<String, String>::new();
    for t in &archive.payload.tasks {
        let nid = new_id();
        task_id_map.insert(t.id.clone(), nid.clone());
        let _ = rt.store.create_task(&TaskRecord {
            id: nid,
            project_id: new_pid.clone(),
            title: t.title.clone(),
            description: t.description.clone(),
            status: t.status.clone(),
            assignee: t.assignee.clone(),
            external_ref: t.external_ref.clone(),
            created_by: t.created_by.clone(),
            created_at_ms: t.created_at_ms,
            updated_at_ms: t.updated_at_ms,
        });
    }

    for sr in &archive.payload.scope_rules {
        let mut cloned = sr.clone();
        cloned.id = new_id();
        cloned.project_id = new_pid.clone();
        let _ = rt.store.upsert_scope_rule(&cloned, &attr.actor_name);
    }
    for rr in &archive.payload.rewrite_rules {
        let mut cloned = rr.clone();
        cloned.id = new_id();
        cloned.project_id = new_pid.clone();
        let _ = rt.store.upsert_rewrite_rule(&cloned, &attr.actor_name);
    }

    let mut exchange_id_map = std::collections::HashMap::<String, String>::new();
    let mut restored_exchanges = 0usize;
    for ex in &archive.payload.exchanges {
        let nid = new_id();
        exchange_id_map.insert(ex.id.clone(), nid.clone());
        let req_raw = STANDARD.decode(&ex.req_raw_base64).unwrap_or_default();
        let resp_raw = STANDARD.decode(&ex.resp_raw_base64).unwrap_or_default();
        let req_orig = STANDARD.decode(&ex.req_original_raw_base64).unwrap_or_default();
        let resp_orig = STANDARD.decode(&ex.resp_original_raw_base64).unwrap_or_default();
        let interims: Vec<Vec<u8>> = ex
            .interim_responses_base64
            .iter()
            .filter_map(|b| STANDARD.decode(b).ok())
            .collect();
        let parent_mapped = ex
            .parent_exchange_id
            .as_ref()
            .and_then(|p| exchange_id_map.get(p).cloned());
        let task_mapped = ex.task_id.as_ref().and_then(|t| task_id_map.get(t).cloned());
        let rec = spidertron_store::NewExchange {
            id: nid,
            project_id: new_pid.clone(),
            scheme: ex.scheme.clone(),
            host: ex.host.clone(),
            port: ex.port,
            method: ex.method.clone(),
            path: ex.path.clone(),
            query: ex.query.clone(),
            http_version: ex.http_version.clone(),
            status_code: ex.status_code,
            content_type: ex.content_type.clone(),
            duration_ms: ex.duration_ms,
            req_headers: parsed_headers_or_empty(&req_raw, true),
            resp_headers: parsed_headers_or_empty(&resp_raw, false),
            req_raw,
            resp_raw,
            req_original_raw: req_orig,
            resp_original_raw: resp_orig,
            interim_responses_raw: interims,
            source: TrafficSource::parse(&ex.source),
            attribution: ActorAttribution::new(
                &ex.actor_name,
                ActorKind::parse(&ex.actor_kind),
                task_mapped,
            )
            .with_basis(AttributionBasis::parse(&ex.attribution_basis)),
            parent_exchange_id: parent_mapped,
            in_scope: ex.in_scope,
            intercepted: ex.intercepted,
            modified: ex.modified,
            is_websocket: ex.is_websocket,
            tags: ex.tags.clone(),
            notes: ex.notes.clone(),
            error_text: ex.error_text.clone(),
            attempt_state: ex.attempt_state.clone(),
            failure_stage: ex.failure_stage.clone(),
            transforms: ex.transforms.clone(),
            truncated: ex.truncated,
            created_at_ms: ex.created_at_ms,
        };
        if rt.store.insert_exchange(&rec).is_ok() {
            restored_exchanges += 1;
        }
    }

    let mut restored_ws = 0usize;
    for f in &archive.payload.ws_frames {
        let Some(mapped_eid) = exchange_id_map.get(&f.exchange_id) else {
            continue;
        };
        let payload_raw = STANDARD.decode(&f.payload_base64).unwrap_or_default();
        let payload_text = String::from_utf8_lossy(&payload_raw).to_string();
        let rec = spidertron_store::WsFrameRecord {
            id: new_id(),
            project_id: new_pid.clone(),
            exchange_id: mapped_eid.clone(),
            frame_index: f.frame_index,
            direction: WsDirection::parse(&f.direction),
            opcode: f.opcode,
            fin: f.fin,
            payload_raw,
            payload_base64: f.payload_base64.clone(),
            payload_text,
            modified: f.modified,
            dropped: f.dropped,
            actor_name: f.actor_name.clone(),
            actor_kind: ActorKind::parse(&f.actor_kind),
            task_id: f.task_id.as_ref().and_then(|t| task_id_map.get(t).cloned()),
            created_at_ms: f.created_at_ms,
        };
        if rt.store.insert_ws_frame(&rec).is_ok() {
            restored_ws += 1;
        }
    }

    let mut restored_findings = 0usize;
    for f in &archive.payload.findings {
        let rec = spidertron_store::FindingRecord {
            id: new_id(),
            project_id: new_pid.clone(),
            exchange_id: f.exchange_id.as_ref().and_then(|e| exchange_id_map.get(e).cloned()),
            rule_id: f.rule_id.clone(),
            title: f.title.clone(),
            severity: f.severity.clone(),
            category: f.category.clone(),
            confidence: f.confidence.clone(),
            description: f.description.clone(),
            evidence: f.evidence.clone(),
            remediation: f.remediation.clone(),
            status: f.status.clone(),
            actor_name: f.actor_name.clone(),
            actor_kind: ActorKind::parse(&f.actor_kind),
            task_id: f.task_id.as_ref().and_then(|t| task_id_map.get(t).cloned()),
            created_at_ms: f.created_at_ms,
        };
        if rt.store.insert_finding(&rec).is_ok() {
            restored_findings += 1;
        }
    }

    let mut restored_replay = 0usize;
    for rs in &archive.payload.replay_sessions {
        let raw_req = STANDARD.decode(&rs.raw_request_base64).unwrap_or_default();
        let rec = ReplaySession {
            id: new_id(),
            project_id: new_pid.clone(),
            name: rs.name.clone(),
            target_host: rs.target_host.clone(),
            target_port: rs.target_port,
            use_tls: rs.use_tls,
            raw_request_text: String::from_utf8_lossy(&raw_req).to_string(),
            raw_request_base64: rs.raw_request_base64.clone(),
            raw_request: raw_req,
            auto_content_length: rs.auto_content_length,
            source_exchange_id: rs
                .source_exchange_id
                .as_ref()
                .and_then(|e| exchange_id_map.get(e).cloned()),
            actor_name: rs.actor_name.clone(),
            actor_kind: ActorKind::parse(&rs.actor_kind),
            task_id: rs.task_id.as_ref().and_then(|t| task_id_map.get(t).cloned()),
            created_at_ms: rs.created_at_ms,
            updated_at_ms: rs.updated_at_ms,
        };
        if rt.store.create_replay_session(&rec).is_ok() {
            restored_replay += 1;
        }
    }

    for (cfg_name, val) in &archive.payload.metadata_configs {
        if let Ok(json_str) = serde_json::to_string(val) {
            let key = format!("{cfg_name}:{new_pid}");
            let _ = rt.store.set_meta(&key, &json_str);
        }
    }

    rt.record_action(
        &new_pid,
        &attr,
        "project.archive_import",
        "project",
        &new_pid,
        format!(
            "Restored project archive '{}' -> '{}' ({} exchanges, {} findings)",
            archive.payload.project_name, final_name, restored_exchanges, restored_findings
        ),
        serde_json::json!({
            "source_project_id": archive.payload.project_id,
            "content_sha256": archive.content_sha256,
            "exchanges": restored_exchanges,
            "ws_frames": restored_ws,
            "findings": restored_findings,
            "replay_sessions": restored_replay,
        }),
    );

    Ok(Json(serde_json::json!({
        "project": created_project,
        "content_sha256": archive.content_sha256,
        "signature_status": archive.signature_status,
        "restored": {
            "tasks": archive.payload.tasks.len(),
            "scope_rules": archive.payload.scope_rules.len(),
            "rewrite_rules": archive.payload.rewrite_rules.len(),
            "exchanges": restored_exchanges,
            "ws_frames": restored_ws,
            "findings": restored_findings,
            "replay_sessions": restored_replay,
        },
        "pending_job_dispositions": archive.payload.pending_job_dispositions,
    })))
}

fn collect_project_interchange_exchanges(
    store: &dyn spidertron_store::ProjectStore,
    pid: &str,
) -> Vec<InterchangeExchange> {
    let mut summaries = store
        .list_exchanges(
            pid,
            &ExchangeFilter {
                limit: 50_000,
                ..Default::default()
            },
        )
        .unwrap_or_default();
    summaries.sort_by_key(|s| s.sequence_num);
    summaries
        .into_iter()
        .filter_map(|s| store.get_exchange(pid, &s.id).ok().flatten())
        .map(|d| InterchangeExchange {
            scheme: d.summary.scheme,
            host: d.summary.host,
            port: d.summary.port,
            method: d.summary.method,
            path: d.summary.path,
            query: d.summary.query,
            http_version: d.summary.http_version,
            status_code: d.summary.status_code,
            content_type: d.summary.content_type,
            duration_ms: d.summary.duration_ms,
            created_at_ms: d.summary.created_at_ms,
            req_raw: d.req_raw,
            resp_raw: d.resp_raw,
            notes: d.summary.notes,
        })
        .collect()
}

fn insert_interchange_exchanges(
    store: &dyn spidertron_store::ProjectStore,
    pid: &str,
    items: Vec<InterchangeExchange>,
    attr: &ActorAttribution,
    tag: &str,
) -> Vec<String> {
    let mut ids = Vec::with_capacity(items.len());
    for ex in items {
        let eid = new_id();
        let rec = spidertron_store::NewExchange {
            id: eid.clone(),
            project_id: pid.to_string(),
            scheme: ex.scheme,
            host: ex.host,
            port: ex.port,
            method: ex.method,
            path: ex.path,
            query: ex.query,
            http_version: ex.http_version,
            status_code: ex.status_code,
            content_type: ex.content_type,
            duration_ms: ex.duration_ms,
            req_headers: parsed_headers_or_empty(&ex.req_raw, true),
            resp_headers: parsed_headers_or_empty(&ex.resp_raw, false),
            req_raw: ex.req_raw,
            resp_raw: ex.resp_raw,
            req_original_raw: Vec::new(),
            resp_original_raw: Vec::new(),
            interim_responses_raw: Vec::new(),
            source: TrafficSource::Api,
            attribution: attr.clone(),
            parent_exchange_id: None,
            in_scope: false,
            intercepted: false,
            modified: false,
            is_websocket: false,
            tags: vec![tag.to_string()],
            notes: ex.notes,
            error_text: String::new(),
            attempt_state: "completed".into(),
            failure_stage: String::new(),
            transforms: Vec::new(),
            truncated: false,
            created_at_ms: ex.created_at_ms,
        };
        if store.insert_exchange(&rec).is_ok() {
            ids.push(eid);
        }
    }
    ids
}

async fn export_project_har(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let items = collect_project_interchange_exchanges(rt.store.as_ref(), &pid);
    let count = items.len();
    let (har, loss_report) = export_har_1_2(&items);
    Ok(Json(serde_json::json!({
        "format": "har_1_2",
        "exchanges_count": count,
        "loss_report": loss_report,
        "content": har,
    })))
}

#[derive(Deserialize)]
struct ImportTextReq {
    content: String,
}

async fn import_project_har(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<ImportTextReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let (items, loss_report) =
        import_har_1_2(&body.content).map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let ids = insert_interchange_exchanges(rt.store.as_ref(), &pid, items, &attr, "imported:har");
    rt.record_action(
        &pid,
        &attr,
        "interchange.import_har",
        "project",
        &pid,
        format!("Imported {} exchanges from HAR 1.2", ids.len()),
        serde_json::json!({ "imported_count": ids.len() }),
    );
    Ok(Json(serde_json::json!({
        "imported_count": ids.len(),
        "exchange_ids": ids,
        "loss_report": loss_report,
    })))
}

async fn export_project_burp_xml(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let items = collect_project_interchange_exchanges(rt.store.as_ref(), &pid);
    let count = items.len();
    let (xml, loss_report) = export_burp_xml(&items);
    Ok(Json(serde_json::json!({
        "format": "burp_xml",
        "exchanges_count": count,
        "loss_report": loss_report,
        "content": xml,
    })))
}

async fn import_project_burp_xml(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<ImportTextReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let (items, loss_report) =
        import_burp_xml(&body.content).map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let ids =
        insert_interchange_exchanges(rt.store.as_ref(), &pid, items, &attr, "imported:burp-xml");
    rt.record_action(
        &pid,
        &attr,
        "interchange.import_burp_xml",
        "project",
        &pid,
        format!("Imported {} exchanges from Burp XML", ids.len()),
        serde_json::json!({ "imported_count": ids.len() }),
    );
    Ok(Json(serde_json::json!({
        "imported_count": ids.len(),
        "exchange_ids": ids,
        "loss_report": loss_report,
    })))
}

// --- PAR-19: WebSocket Reassembled Message View & Reconnectable Conversation Replay ---

async fn list_ws_messages(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, eid)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let raw_frames = rt
        .store
        .list_ws_frames(&pid, &eid)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let inputs: Vec<WsFrameInput> = raw_frames
        .iter()
        .map(|f| WsFrameInput {
            frame_index: f.frame_index,
            direction: f.direction,
            opcode: f.opcode,
            fin: f.fin,
            rsv: 0,
            masked: f.direction == WsDirection::ClientToServer,
            payload: f.payload_raw.clone(),
        })
        .collect();
    let messages = reassemble_ws_messages(
        &inputs,
        DEFAULT_MAX_WS_MESSAGE_BYTES,
        DEFAULT_MAX_WS_DECOMPRESSED_BYTES,
    );
    Ok(Json(serde_json::json!({
        "exchange_id": eid,
        "raw_frame_count": raw_frames.len(),
        "message_count": messages.len(),
        "messages": messages,
    })))
}

async fn list_ws_conversations_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Json<Vec<WsConversation>> {
    Json(load_ws_conversations(rt.store.as_ref(), &pid))
}

async fn upsert_ws_conversation_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(mut conv): Json<WsConversation>,
) -> Result<Json<WsConversation>, ApiErr> {
    if conv.name.trim().is_empty() || conv.target_host.trim().is_empty() {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "name and target_host are required",
        ));
    }
    if conv.id.trim().is_empty() {
        conv.id = new_id();
    }
    conv.project_id = pid.clone();
    if conv.created_at_ms == 0 {
        conv.created_at_ms = now_ms();
    }
    let mut items = load_ws_conversations(rt.store.as_ref(), &pid);
    if let Some(pos) = items.iter().position(|c| c.id == conv.id) {
        items[pos] = conv.clone();
    } else {
        items.push(conv.clone());
    }
    save_ws_conversations(rt.store.as_ref(), &pid, &items)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "ws.conversation_upsert",
        "ws_conversation",
        &conv.id,
        format!(
            "Saved WS conversation '{}' ({}:{}, {} steps)",
            conv.name,
            conv.target_host,
            conv.target_port,
            conv.steps.len()
        ),
        serde_json::json!({ "steps": conv.steps.len() }),
    );
    Ok(Json(conv))
}

async fn delete_ws_conversation_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, cid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let mut items = load_ws_conversations(rt.store.as_ref(), &pid);
    items.retain(|c| c.id != cid);
    save_ws_conversations(rt.store.as_ref(), &pid, &items)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "ws.conversation_delete",
        "ws_conversation",
        &cid,
        format!("Deleted WS conversation {cid}"),
        serde_json::json!({}),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn replay_ws_conversation_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, cid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<WsReplayResult>, ApiErr> {
    let items = load_ws_conversations(rt.store.as_ref(), &pid);
    let conv = items
        .into_iter()
        .find(|c| c.id == cid)
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, format!("ws conversation '{cid}' not found")))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let res = replay_ws_conversation(
        Arc::clone(&rt.store),
        rt.proxy_ctx.events.clone(),
        &conv,
        attr.clone(),
    )
    .await
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    rt.record_action(
        &pid,
        &attr,
        "ws.conversation_replay",
        "ws_conversation",
        &cid,
        format!(
            "Replayed WS conversation '{}' (connected={}, sent={}, recv={})",
            conv.name, res.connected, res.sent_frames, res.received_frames
        ),
        serde_json::json!({
            "exchange_id": res.exchange_id,
            "connected": res.connected,
            "handshake_status": res.handshake_status,
            "replay_mode": res.replay_mode,
        }),
    );
    Ok(Json(res))
}

// --- PAR-20: Passive Surface Extraction, Reference Locator & Soft-404 Content Discovery ---

#[derive(Deserialize)]
struct DiscoveryQueryParams {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    q: Option<String>,
}

fn load_discovery_inputs(
    store: &dyn spidertron_store::ProjectStore,
    pid: &str,
    limit: usize,
) -> (Vec<DiscoveryExchangeInput>, usize) {
    let all_summaries = store
        .list_exchanges(
            pid,
            &ExchangeFilter {
                limit: 50_000,
                ..Default::default()
            },
        )
        .unwrap_or_default();
    let total = all_summaries.len();
    let inputs: Vec<DiscoveryExchangeInput> = all_summaries
        .into_iter()
        .take(limit)
        .filter_map(|s| store.get_exchange(pid, &s.id).ok().flatten())
        .map(|d| DiscoveryExchangeInput {
            exchange_id: d.summary.id,
            scheme: d.summary.scheme,
            host: d.summary.host,
            port: d.summary.port,
            method: d.summary.method,
            path: d.summary.path,
            query: d.summary.query,
            status_code: d.summary.status_code,
            content_type: d.summary.content_type,
            req_headers: d.req_headers,
            resp_headers: d.resp_headers,
            req_raw: d.req_raw,
            resp_raw: d.resp_raw,
            created_at_ms: d.summary.created_at_ms,
        })
        .collect();
    (inputs, total)
}

async fn discovery_summary_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    Query(q): Query<DiscoveryQueryParams>,
) -> Json<serde_json::Value> {
    let limit = q.limit.unwrap_or(2000).clamp(1, 20_000);
    let (inputs, total) = load_discovery_inputs(rt.store.as_ref(), &pid, limit);
    let summary = extract_passive_surface(&inputs, total);
    Json(serde_json::to_value(summary).unwrap_or_default())
}

async fn discovery_references_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    Query(q): Query<DiscoveryQueryParams>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let needle = q.q.unwrap_or_default();
    if needle.trim().is_empty() {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "query parameter 'q' is required",
        ));
    }
    let limit = q.limit.unwrap_or(2000).clamp(1, 20_000);
    let (inputs, total) = load_discovery_inputs(rt.store.as_ref(), &pid, limit);
    let hits = find_resource_references(&inputs, &needle);
    Ok(Json(serde_json::json!({
        "query": needle,
        "exchanges_scanned": inputs.len(),
        "total_exchanges_in_project": total,
        "bounded_incomplete": total > inputs.len(),
        "hits": hits,
    })))
}

#[derive(Deserialize)]
struct DiscoveryProbeApiReq {
    target_host: String,
    target_port: u16,
    #[serde(default)]
    use_tls: bool,
    #[serde(default = "default_disc_base_path")]
    base_path: String,
    #[serde(default)]
    candidate_paths: Vec<String>,
    #[serde(default)]
    candidate_params: Vec<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    pool_id: Option<String>,
    #[serde(default = "default_disc_max_probes")]
    max_probes: usize,
}

fn default_disc_base_path() -> String {
    "/".into()
}

fn default_disc_max_probes() -> usize {
    100
}

async fn discovery_probe_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<DiscoveryProbeApiReq>,
) -> Result<Json<ContentDiscoveryReport>, ApiErr> {
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let report = run_content_discovery(
        Arc::clone(&rt.store),
        rt.proxy_ctx.events.clone(),
        ContentDiscoveryRequest {
            project_id: pid.clone(),
            target_host: body.target_host.clone(),
            target_port: body.target_port,
            use_tls: body.use_tls,
            base_path: body.base_path,
            candidate_paths: body.candidate_paths,
            candidate_params: body.candidate_params,
            session_id: body.session_id,
            pool_id: body.pool_id,
            max_probes: body.max_probes,
        },
        attr.clone(),
    )
    .await
    .map_err(|e| err_resp(StatusCode::FORBIDDEN, e))?;

    rt.record_action(
        &pid,
        &attr,
        "discovery.probe",
        "project",
        &pid,
        format!(
            "Active discovery against {}:{} (probed={}, discovered={}, filtered_soft404={})",
            body.target_host,
            body.target_port,
            report.probed_count,
            report.discovered.len(),
            report.filtered_soft404_count
        ),
        serde_json::json!({
            "probed_count": report.probed_count,
            "discovered_count": report.discovered.len(),
            "filtered_soft404_count": report.filtered_soft404_count,
            "wildcard_detected": report.baseline.wildcard_detected,
        }),
    );

    Ok(Json(report))
}

// --- PAR-12: API Definitions (OpenAPI / Swagger / Postman / GraphQL Introspection) ---

async fn spec_matrix_handler() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "matrix_version": SPEC_MATRIX_VERSION,
        "formats": spec_import_support_matrix(),
    }))
}

#[derive(Deserialize)]
struct SpecImportReq {
    /// openapi | postman | graphql_introspection
    format: String,
    content: String,
    #[serde(default)]
    server_url: Option<String>,
    #[serde(default)]
    save_to_replay: bool,
}

async fn spec_import_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<SpecImportReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let result = match body.format.trim().to_ascii_lowercase().as_str() {
        "openapi" | "swagger" => import_openapi_json(&body.content, body.server_url.as_deref()),
        "postman" => import_postman_collection_json(&body.content),
        "graphql" | "graphql_introspection" => import_graphql_introspection_json(
            &body.content,
            body.server_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://example.local/graphql"),
        ),
        other => Err(format!(
            "unsupported spec format '{other}'; supported: openapi, postman, graphql_introspection"
        )),
    }
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;

    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let mut created_replay_ids = Vec::new();
    if body.save_to_replay {
        let now = now_ms();
        for req in &result.requests {
            let sid = new_id();
            let raw_bytes = req.raw_request_text.as_bytes().to_vec();
            let sess = ReplaySession {
                id: sid.clone(),
                project_id: pid.clone(),
                name: req.name.chars().take(64).collect(),
                target_host: req.host.clone(),
                target_port: req.port,
                use_tls: req.scheme == "https",
                raw_request_base64: req.raw_request_base64.clone(),
                raw_request_text: req.raw_request_text.clone(),
                raw_request: raw_bytes,
                auto_content_length: true,
                source_exchange_id: None,
                actor_name: attr.actor_name.clone(),
                actor_kind: attr.actor_kind.clone(),
                task_id: attr.task_id.clone(),
                created_at_ms: now,
                updated_at_ms: now,
            };
            if rt.store.create_replay_session(&sess).is_ok() {
                created_replay_ids.push(sid);
            }
        }
    }

    rt.record_action(
        &pid,
        &attr,
        "specs.import",
        "project",
        &pid,
        format!(
            "Imported {} spec '{}' ({} generated requests, {} skipped scripts)",
            result.format,
            result.title,
            result.requests.len(),
            result.skipped_scripts
        ),
        serde_json::json!({
            "format": result.format,
            "detected_version": result.detected_version,
            "requests_count": result.requests.len(),
            "skipped_scripts": result.skipped_scripts,
            "saved_replay_sessions": created_replay_ids.len(),
        }),
    );

    Ok(Json(serde_json::json!({
        "import": result,
        "created_replay_session_ids": created_replay_ids,
    })))
}

// --- PAR-16: Multi-Identity Authorization Matrix Runner ---

async fn list_authz_matrices_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Json<Vec<AuthzMatrixSpec>> {
    Json(load_authz_matrices(rt.store.as_ref(), &pid))
}

async fn upsert_authz_matrix_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(mut spec): Json<AuthzMatrixSpec>,
) -> Result<Json<AuthzMatrixSpec>, ApiErr> {
    if spec.name.trim().is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "matrix name is required"));
    }
    if spec.id.trim().is_empty() {
        spec.id = new_id();
    }
    spec.project_id = pid.clone();
    if spec.created_at_ms == 0 {
        spec.created_at_ms = now_ms();
    }
    let mut items = load_authz_matrices(rt.store.as_ref(), &pid);
    if let Some(pos) = items.iter().position(|m| m.id == spec.id) {
        items[pos] = spec.clone();
    } else {
        items.push(spec.clone());
    }
    save_authz_matrices(rt.store.as_ref(), &pid, &items)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "authz.matrix_upsert",
        "authz_matrix",
        &spec.id,
        format!(
            "Saved authz matrix '{}' ({} identities x {} endpoints)",
            spec.name,
            spec.identities.len(),
            spec.endpoints.len()
        ),
        serde_json::json!({
            "identities": spec.identities.len(),
            "endpoints": spec.endpoints.len(),
        }),
    );
    Ok(Json(spec))
}

async fn delete_authz_matrix_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, mid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let mut items = load_authz_matrices(rt.store.as_ref(), &pid);
    items.retain(|m| m.id != mid);
    save_authz_matrices(rt.store.as_ref(), &pid, &items)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "authz.matrix_delete",
        "authz_matrix",
        &mid,
        format!("Deleted authz matrix {mid}"),
        serde_json::json!({}),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn run_authz_matrix_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, mid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<AuthzMatrixRunResult>, ApiErr> {
    let items = load_authz_matrices(rt.store.as_ref(), &pid);
    let matrix = items
        .into_iter()
        .find(|m| m.id == mid)
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, format!("authz matrix '{mid}' not found")))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let res = run_authz_matrix(
        Arc::clone(&rt.store),
        rt.proxy_ctx.events.clone(),
        &matrix,
        attr.clone(),
    )
    .await
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    rt.record_action(
        &pid,
        &attr,
        "authz.matrix_run",
        "authz_matrix",
        &mid,
        format!(
            "Ran authz matrix '{}' (cells={}, violations={}, review={}, unknown={})",
            matrix.name, res.total_cells, res.policy_violations, res.review_required, res.unknown_policy
        ),
        serde_json::json!({
            "total_cells": res.total_cells,
            "policy_violations": res.policy_violations,
            "review_required": res.review_required,
            "unknown_policy": res.unknown_policy,
        }),
    );
    Ok(Json(res))
}

// --- PAR-18: Self-Hostable Local HTTP OAST Callback Receiver & Token Correlator ---

async fn oast_status_handler(
    State(rt): State<Arc<NodeRuntime>>,
) -> Json<spidertron_proxy::OastStatus> {
    Json(rt.oast.status(rt.store.as_ref()))
}

#[derive(Deserialize)]
struct OastStartReq {
    #[serde(default = "default_oast_bind")]
    listen_addr: String,
    #[serde(default)]
    public_base_url: Option<String>,
}

fn default_oast_bind() -> String {
    "127.0.0.1:0".into()
}

async fn oast_start_handler(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
    body_opt: Option<Json<OastStartReq>>,
) -> Result<Json<spidertron_proxy::OastStatus>, ApiErr> {
    let body = body_opt.map(|j| j.0).unwrap_or(OastStartReq {
        listen_addr: default_oast_bind(),
        public_base_url: None,
    });
    let st = rt
        .oast
        .start_listener(Arc::clone(&rt.store), &body.listen_addr, body.public_base_url)
        .await
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let pid = rt.proxy_ctx.active_project_id.read().unwrap().clone();
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "oast.start",
        "oast",
        "local_http_callback",
        format!(
            "Started local OAST HTTP callback listener on {}",
            st.listen_addr.as_deref().unwrap_or("")
        ),
        serde_json::json!({ "listen_addr": st.listen_addr, "public_base_url": st.public_base_url }),
    );
    Ok(Json(st))
}

async fn oast_stop_handler(
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
) -> Json<spidertron_proxy::OastStatus> {
    rt.oast.stop_listener();
    let pid = rt.proxy_ctx.active_project_id.read().unwrap().clone();
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "oast.stop",
        "oast",
        "local_http_callback",
        "Stopped local OAST HTTP callback listener",
        serde_json::json!({}),
    );
    Json(rt.oast.status(rt.store.as_ref()))
}

#[derive(Deserialize, Default)]
struct OastGenerateTokenReq {
    #[serde(default)]
    label: String,
    #[serde(default)]
    source_exchange_id: Option<String>,
    #[serde(default)]
    check_id: Option<String>,
    #[serde(default)]
    insertion_point: Option<String>,
    #[serde(default = "default_oast_ttl")]
    ttl_secs: i64,
}

fn default_oast_ttl() -> i64 {
    3600
}

async fn oast_generate_token_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    body_opt: Option<Json<OastGenerateTokenReq>>,
) -> Result<Json<spidertron_proxy::OastTokenRecord>, ApiErr> {
    let body = body_opt.map(|j| j.0).unwrap_or_default();
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    let rec = rt
        .oast
        .generate_token(
            rt.store.as_ref(),
            &pid,
            &body.label,
            &attr.actor_name,
            attr.task_id.clone(),
            body.source_exchange_id,
            body.check_id,
            body.insertion_point,
            body.ttl_secs,
        )
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    rt.record_action(
        &pid,
        &attr,
        "oast.generate_token",
        "oast_token",
        &rec.token,
        format!("Generated OAST callback token '{}' ({})", rec.label, rec.token),
        serde_json::json!({ "callback_url": rec.callback_url, "expires_at_ms": rec.expires_at_ms }),
    );
    Ok(Json(rec))
}

async fn oast_list_tokens_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Json<Vec<spidertron_proxy::OastTokenRecord>> {
    Json(rt.oast.list_project_tokens(rt.store.as_ref(), &pid))
}

#[derive(Deserialize)]
struct OastInteractionQuery {
    #[serde(default)]
    token: Option<String>,
}

async fn oast_list_interactions_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    Query(q): Query<OastInteractionQuery>,
) -> Json<Vec<spidertron_proxy::OastInteractionRecord>> {
    Json(
        rt.oast
            .list_project_interactions(rt.store.as_ref(), &pid, q.token.as_deref()),
    )
}

// --- PAR-24: Declarative Inspectable Workflows & Testable Response-Rewrite Presets ---

const META_WORKFLOWS_PREFIX: &str = "workflows:";

fn load_project_workflows(
    store: &dyn spidertron_store::ProjectStore,
    pid: &str,
) -> Vec<WorkflowDefinition> {
    let key = format!("{META_WORKFLOWS_PREFIX}{pid}");
    store
        .get_meta(&key)
        .ok()
        .flatten()
        .and_then(|j| serde_json::from_str::<Vec<WorkflowDefinition>>(&j).ok())
        .unwrap_or_default()
}

fn save_project_workflows(
    store: &dyn spidertron_store::ProjectStore,
    pid: &str,
    items: &[WorkflowDefinition],
) -> Result<(), String> {
    let key = format!("{META_WORKFLOWS_PREFIX}{pid}");
    let json = serde_json::to_string(items).map_err(|e| e.to_string())?;
    store.set_meta(&key, &json).map_err(|e| e.to_string())
}

async fn list_rewrite_presets_handler() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "presets": list_response_rewrite_presets(),
    }))
}

#[derive(Deserialize)]
struct PreviewPresetReq {
    preset_id: String,
    #[serde(default)]
    project_id: String,
    sample_html: String,
}

async fn preview_rewrite_preset_handler(
    Json(body): Json<PreviewPresetReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let res = preview_response_rewrite_preset(&body.preset_id, &body.project_id, &body.sample_html)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn list_workflows_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
) -> Json<Vec<WorkflowDefinition>> {
    Json(load_project_workflows(rt.store.as_ref(), &pid))
}

async fn upsert_workflow_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path(pid): Path<String>,
    headers: HeaderMap,
    Json(mut def): Json<WorkflowDefinition>,
) -> Result<Json<WorkflowDefinition>, ApiErr> {
    if def.name.trim().is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "workflow name is required"));
    }
    if def.id.trim().is_empty() {
        def.id = new_id();
    }
    def.project_id = pid.clone();
    validate_workflow(&def).map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;

    let mut items = load_project_workflows(rt.store.as_ref(), &pid);
    if let Some(pos) = items.iter().position(|w| w.id == def.id) {
        items[pos] = def.clone();
    } else {
        items.push(def.clone());
    }
    save_project_workflows(rt.store.as_ref(), &pid, &items)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "workflow.upsert",
        "workflow",
        &def.id,
        format!("Saved {:?} workflow '{}' ({} nodes)", def.kind, def.name, def.nodes.len()),
        serde_json::json!({ "kind": def.kind, "nodes": def.nodes.len() }),
    );
    Ok(Json(def))
}

async fn delete_workflow_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, wid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let mut items = load_project_workflows(rt.store.as_ref(), &pid);
    items.retain(|w| w.id != wid);
    save_project_workflows(rt.store.as_ref(), &pid, &items)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let attr = attribution_from_headers(&headers, &rt, None, None, None);
    rt.record_action(
        &pid,
        &attr,
        "workflow.delete",
        "workflow",
        &wid,
        format!("Deleted workflow {wid}"),
        serde_json::json!({}),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize, Default)]
struct RunWorkflowReq {
    #[serde(default)]
    input_text: Option<String>,
    #[serde(default)]
    exchange_id: Option<String>,
    #[serde(default)]
    variables: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    persist_findings: bool,
}

async fn run_workflow_handler(
    State(rt): State<Arc<NodeRuntime>>,
    Path((pid, wid)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<RunWorkflowReq>,
) -> Result<Json<WorkflowRunResult>, ApiErr> {
    let items = load_project_workflows(rt.store.as_ref(), &pid);
    let def = items
        .into_iter()
        .find(|w| w.id == wid)
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, format!("workflow '{wid}' not found")))?;

    let input_text = if let Some(ref txt) = body.input_text {
        txt.clone()
    } else if let Some(ref eid) = body.exchange_id {
        let ex = rt
            .store
            .get_exchange(&pid, eid)
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, format!("exchange '{eid}' not found")))?;
        format!("{}\n\n{}", ex.req_text, ex.resp_text)
    } else {
        String::new()
    };

    let result = execute_workflow(&def, &input_text, body.variables, body.dry_run);
    let attr = attribution_from_headers(&headers, &rt, None, None, None);

    if result.ok && !body.dry_run && body.persist_findings {
        for f in &result.emitted_findings {
            let dup = body
                .exchange_id
                .as_deref()
                .map(|eid| rt.store.finding_exists(&pid, eid, &f.rule_id).unwrap_or(false))
                .unwrap_or(false);
            if dup {
                continue;
            }
            let rec = spidertron_store::FindingRecord {
                id: new_id(),
                project_id: pid.clone(),
                exchange_id: body.exchange_id.clone(),
                rule_id: f.rule_id.clone(),
                title: f.title.clone(),
                severity: f.severity.clone(),
                category: f.category.clone(),
                confidence: f.confidence.clone(),
                description: f.description.clone(),
                evidence: f.evidence.clone(),
                remediation: f.remediation.clone(),
                status: "open".into(),
                actor_name: attr.actor_name.clone(),
                actor_kind: attr.actor_kind.clone(),
                task_id: attr.task_id.clone(),
                created_at_ms: now_ms(),
            };
            if let Ok(saved) = rt.store.insert_finding(&rec) {
                let _ = rt.proxy_ctx.events.send(spidertron_proxy::NodeEvent::FindingRecorded(saved));
            }
        }
    }

    rt.record_action(
        &pid,
        &attr,
        "workflow.run",
        "workflow",
        &wid,
        format!(
            "Ran workflow '{}' (ok={}, dry_run={}, findings={})",
            def.name,
            result.ok,
            body.dry_run,
            result.emitted_findings.len()
        ),
        serde_json::json!({
            "ok": result.ok,
            "dry_run": body.dry_run,
            "emitted_findings": result.emitted_findings.len(),
        }),
    );

    Ok(Json(result))
}

fn decode_raw_input(b64: Option<String>, text: Option<String>) -> Result<Vec<u8>, ApiErr> {
    if let Some(b) = b64 {
        STANDARD
            .decode(b)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("invalid base64: {e}")))
    } else {
        Ok(text.unwrap_or_default().into_bytes())
    }
}
