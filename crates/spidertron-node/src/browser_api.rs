//! Control API for interactive browser sessions (R2) and their WebAuthn virtual authenticators
//! (C2): `/api/projects/{pid}/browser/sessions[...]`.
//!
//! Roles: every route that drives a session or reads live browser state (snapshot, cookies,
//! storage) is a POST and needs `request_gen` or `admin`; `read_only` can list sessions and
//! read their action log, network list, console, dialogs, downloads and latest screenshot.
//! Only the credential that created a session, or an admin, may drive or close it. A paired
//! agent's requests always carry its own identity, and agent scope confinement applies to
//! every request its session sends.

use crate::api::{attribution_from_headers, typed_err, ApiErr};
use crate::runtime::NodeRuntime;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use spidertron_core::auth::{ApiTokenRole, AuthContext};
use spidertron_proxy::browser_sessions::{
    ActionCtx, BrowserCreateOptions, BrowserError, InteractiveSession, SessionOwner,
};
use std::future::Future;
use std::sync::Arc;

pub(crate) fn routes() -> Router<Arc<NodeRuntime>> {
    let base = "/api/projects/{pid}/browser/sessions";
    Router::new()
        .route(base, get(list_sessions).post(create_session))
        .route(&format!("{base}/{{sid}}"), get(get_session).delete(close_session))
        .route(&format!("{base}/{{sid}}/close"), post(close_session))
        .route(&format!("{base}/{{sid}}/navigate"), post(navigate))
        .route(&format!("{base}/{{sid}}/snapshot"), post(snapshot))
        .route(&format!("{base}/{{sid}}/screenshot"), get(latest_screenshot).post(screenshot))
        .route(&format!("{base}/{{sid}}/click"), post(click))
        .route(&format!("{base}/{{sid}}/fill"), post(fill))
        .route(&format!("{base}/{{sid}}/type"), post(type_text))
        .route(&format!("{base}/{{sid}}/press"), post(press))
        .route(&format!("{base}/{{sid}}/select"), post(select))
        .route(&format!("{base}/{{sid}}/wait"), post(wait))
        .route(&format!("{base}/{{sid}}/eval"), post(evaluate))
        .route(&format!("{base}/{{sid}}/console"), get(console))
        .route(&format!("{base}/{{sid}}/dialogs"), get(dialogs))
        .route(&format!("{base}/{{sid}}/dialog"), post(dialog))
        .route(&format!("{base}/{{sid}}/network"), get(network))
        .route(&format!("{base}/{{sid}}/actions"), get(actions))
        .route(&format!("{base}/{{sid}}/cookies"), post(cookies))
        .route(&format!("{base}/{{sid}}/storage"), post(storage))
        .route(&format!("{base}/{{sid}}/downloads"), get(downloads))
        .route(&format!("{base}/{{sid}}/downloads/{{guid}}"), get(download))
        .route(&format!("{base}/{{sid}}/webauthn/authenticators"), get(list_authenticators).post(add_authenticator))
        .route(&format!("{base}/{{sid}}/webauthn/authenticators/{{aid}}"), post(authenticator_op))
        .route(&format!("{base}/{{sid}}/webauthn/authenticators/{{aid}}/credentials"), get(credentials))
}

fn browser_err(e: BrowserError) -> ApiErr {
    typed_err(StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), e.code, e.message)
}

fn not_found(rt: &NodeRuntime, pid: &str, sid: &str) -> ApiErr {
    if rt.browser.closed_summary(pid, sid).is_some() {
        typed_err(StatusCode::GONE, "session_closed", "the browser session is closed")
    } else {
        typed_err(StatusCode::NOT_FOUND, "not_found", "no such browser session in this project")
    }
}

fn session(rt: &NodeRuntime, pid: &str, sid: &str) -> Result<Arc<InteractiveSession>, ApiErr> {
    rt.browser.get(pid, sid).ok_or_else(|| not_found(rt, pid, sid))
}

fn may_drive(auth: &AuthContext, session: &InteractiveSession) -> bool {
    auth.role == ApiTokenRole::Admin
        || (auth.principal == session.owner.principal && auth.token_id == session.owner.token_id)
}

/// Run one action: owner check, session action log, the node's actions ledger, and the
/// requests the action caused. `details` must not hold secrets: it goes to the ledger.
#[allow(clippy::too_many_arguments)]
async fn run_action<F, Fut>(
    rt: &Arc<NodeRuntime>, auth: &AuthContext, headers: &HeaderMap, pid: &str, sid: &str,
    op: &str, summary: String, mut details: Value, f: F,
) -> Result<Json<Value>, ApiErr>
where
    F: FnOnce(Arc<InteractiveSession>, ActionCtx) -> Fut,
    Fut: Future<Output = Result<Value, BrowserError>>,
{
    let session = session(rt, pid, sid)?;
    if !may_drive(auth, &session) {
        return Err(typed_err(StatusCode::FORBIDDEN, "not_session_owner",
            "only the credential that created this browser session, or an admin, can drive it"));
    }
    let attribution = attribution_from_headers(headers, rt, None, None, None);
    let ctx = ActionCtx::new(attribution.clone());
    session.begin_action(&ctx, op, &summary);
    let result = f(Arc::clone(&session), ctx.clone()).await;
    session.finish_action(&ctx, result.as_ref().err().map(|e| e.message.as_str()));
    let requests = session.action_requests(&ctx.action_id);
    if let Some(obj) = details.as_object_mut() {
        obj.insert("action_id".into(), json!(ctx.action_id));
        obj.insert("session_id".into(), json!(sid));
        obj.insert("ok".into(), json!(result.is_ok()));
        if let Err(e) = &result {
            obj.insert("error".into(), json!(e.message));
        }
        obj.insert("requests".into(), json!(requests.len()));
        obj.insert("exchange_ids".into(), json!(requests.iter().filter_map(|r| r.exchange_id.clone()).take(50).collect::<Vec<_>>()));
        obj.insert("blocked".into(), json!(requests.iter().filter(|r| r.status == "blocked").count()));
    }
    rt.record_action(pid, &attribution, &format!("browser.{op}"), "browser_session", sid, summary, details);
    result.map(Json).map_err(browser_err)
}

fn opt_str(v: &Option<String>) -> Option<&str> {
    v.as_deref().filter(|s| !s.is_empty())
}

#[derive(Deserialize, Default)]
struct CreateBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    start_url: Option<String>,
    #[serde(default)]
    viewport_width: Option<u32>,
    #[serde(default)]
    viewport_height: Option<u32>,
    #[serde(default)]
    idle_timeout_secs: Option<u64>,
    #[serde(default)]
    max_requests: Option<u32>,
    #[serde(default)]
    requests_per_second: Option<f64>,
    #[serde(default)]
    pool_id: Option<String>,
    #[serde(default)]
    allow_script: bool,
    #[serde(default)]
    identity_session_id: Option<String>,
    #[serde(default)]
    wait: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

async fn list_sessions(State(rt): State<Arc<NodeRuntime>>, Path(pid): Path<String>) -> Json<Value> {
    Json(json!({"sessions": rt.browser.list(&pid), "max_sessions": spidertron_proxy::browser_sessions::MAX_BROWSER_SESSIONS,
        "live_on_node": rt.browser.live_count()}))
}

async fn create_session(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path(pid): Path<String>, body: Option<Json<CreateBody>>,
) -> Result<Json<Value>, ApiErr> {
    let body = body.map(|Json(b)| b).unwrap_or_default();
    if rt.store.get_project(&pid).ok().flatten().is_none() {
        return Err(typed_err(StatusCode::NOT_FOUND, "unknown_project", "no such project"));
    }
    let attribution = attribution_from_headers(&headers, &rt, None, None, None);
    let owner = SessionOwner {
        principal: auth.principal.clone(),
        token_id: auth.token_id.clone(),
        actor_name: attribution.actor_name.clone(),
        actor_kind: attribution.actor_kind.as_str().to_string(),
    };
    let ctx = ActionCtx::new(attribution.clone());
    let options = BrowserCreateOptions {
        name: body.name.clone(),
        viewport_width: body.viewport_width,
        viewport_height: body.viewport_height,
        idle_timeout_secs: body.idle_timeout_secs,
        max_requests: body.max_requests,
        requests_per_second: body.requests_per_second,
        pool_id: body.pool_id.clone(),
        allow_script: body.allow_script,
        identity_session_id: body.identity_session_id.clone(),
    };
    let created = rt.browser.create(&pid, owner, &ctx, options).await;
    let session = match created {
        Ok(s) => s,
        Err(e) => {
            rt.record_action(&pid, &attribution, "browser.create", "browser_session", "", format!("Browser session could not start: {}", e.message),
                json!({"ok": false, "error": e.message}));
            return Err(browser_err(e));
        }
    };
    session.begin_action(&ctx, "create", format!("Created browser session {}", session.name));
    session.finish_action(&ctx, None);
    rt.record_action(&pid, &attribution, "browser.create", "browser_session", &session.id,
        format!("Started browser session {}", session.name), json!({
            "action_id": ctx.action_id, "session_id": session.id, "allow_script": session.allow_script,
            "max_requests": session.max_requests, "idle_timeout_secs": session.idle_timeout.as_secs(),
            "identity_session_id": session.identity_session_id, "ok": true,
        }));
    let mut out = json!({"session": session.summary()});
    if let Some(url) = opt_str(&body.start_url) {
        let url = url.to_string();
        let wait = body.wait.clone().unwrap_or_else(|| "load".into());
        let timeout = body.timeout_ms;
        let nav = run_action(&rt, &auth, &headers, &pid, &session.id, "navigate", format!("Navigate to {url}"),
            json!({"url": url}), |s, ctx| async move { s.navigate(&ctx, &url, &wait, timeout).await }).await;
        match nav {
            Ok(Json(v)) => out["navigation"] = v,
            Err((_, Json(e))) => out["navigation_error"] = e,
        }
        out["session"] = session.summary();
    }
    Ok(Json(out))
}

async fn get_session(State(rt): State<Arc<NodeRuntime>>, Path((pid, sid)): Path<(String, String)>) -> Result<Json<Value>, ApiErr> {
    match rt.browser.get(&pid, &sid) {
        Some(s) => Ok(Json(s.summary())),
        None => rt.browser.closed_summary(&pid, &sid).map(Json)
            .ok_or_else(|| typed_err(StatusCode::NOT_FOUND, "not_found", "no such browser session in this project")),
    }
}

async fn close_session(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>,
) -> Result<Json<Value>, ApiErr> {
    let s = session(&rt, &pid, &sid)?;
    if !may_drive(&auth, &s) {
        return Err(typed_err(StatusCode::FORBIDDEN, "not_session_owner",
            "only the credential that created this browser session, or an admin, can close it"));
    }
    let attribution = attribution_from_headers(&headers, &rt, None, None, None);
    let summary = rt.browser.close(&pid, &sid, "closed by caller").await.ok_or_else(|| not_found(&rt, &pid, &sid))?;
    rt.record_action(&pid, &attribution, "browser.close", "browser_session", &sid, format!("Closed browser session {}", s.name),
        json!({"session_id": sid, "requests_sent": summary["requests_sent"], "requests_blocked": summary["requests_blocked"]}));
    Ok(Json(summary))
}

#[derive(Deserialize)]
struct NavigateBody {
    url: String,
    #[serde(default)]
    wait: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

async fn navigate(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>, Json(body): Json<NavigateBody>,
) -> Result<Json<Value>, ApiErr> {
    let wait = body.wait.unwrap_or_else(|| "load".into());
    if !matches!(wait.as_str(), "load" | "networkidle" | "none") {
        return Err(typed_err(StatusCode::BAD_REQUEST, "bad_request", "wait is load, networkidle or none"));
    }
    let url = body.url;
    run_action(&rt, &auth, &headers, &pid, &sid, "navigate", format!("Navigate to {url}"), json!({"url": url}),
        |s, ctx| async move { s.navigate(&ctx, &url, &wait, body.timeout_ms).await }).await
}

#[derive(Deserialize, Default)]
struct SnapshotBody {
    #[serde(default)]
    include_html: bool,
    #[serde(default)]
    max_html_chars: Option<usize>,
}

async fn snapshot(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>, body: Option<Json<SnapshotBody>>,
) -> Result<Json<Value>, ApiErr> {
    let body = body.map(|Json(b)| b).unwrap_or_default();
    run_action(&rt, &auth, &headers, &pid, &sid, "snapshot", "Snapshot the page".into(), json!({"include_html": body.include_html}),
        |s, ctx| async move { s.snapshot(&ctx, body.include_html, body.max_html_chars).await }).await
}

#[derive(Deserialize, Default)]
struct ScreenshotBody {
    #[serde(default)]
    full_page: bool,
}

async fn screenshot(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>, body: Option<Json<ScreenshotBody>>,
) -> Result<Json<Value>, ApiErr> {
    let full_page = body.map(|Json(b)| b.full_page).unwrap_or(false);
    run_action(&rt, &auth, &headers, &pid, &sid, "screenshot", "Capture a screenshot".into(), json!({"full_page": full_page}),
        |s, ctx| async move { s.screenshot(&ctx, full_page).await }).await
}

async fn latest_screenshot(State(rt): State<Arc<NodeRuntime>>, Path((pid, sid)): Path<(String, String)>) -> Result<Json<Value>, ApiErr> {
    let s = session(&rt, &pid, &sid)?;
    let (png, at) = s.latest_screenshot().ok_or_else(|| typed_err(StatusCode::NOT_FOUND, "no_screenshot", "no screenshot has been captured in this session"))?;
    Ok(Json(json!({"png_base64": png, "captured_at_ms": at})))
}

#[derive(Deserialize, Default)]
struct TargetBody {
    #[serde(default, rename = "ref")]
    reference: Option<String>,
    #[serde(default)]
    selector: Option<String>,
    #[serde(default)]
    button: Option<String>,
    #[serde(default)]
    click_count: Option<u32>,
    #[serde(default)]
    force: bool,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    values: Vec<String>,
}

fn target_label(b: &TargetBody) -> String {
    match (opt_str(&b.reference), opt_str(&b.selector)) {
        (Some(r), _) => format!("ref {r}"),
        (None, Some(s)) => format!("selector {}", s.chars().take(120).collect::<String>()),
        _ => "focused element".into(),
    }
}

async fn click(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>, Json(b): Json<TargetBody>,
) -> Result<Json<Value>, ApiErr> {
    let label = target_label(&b);
    run_action(&rt, &auth, &headers, &pid, &sid, "click", format!("Click {label}"),
        json!({"ref": b.reference, "selector": b.selector, "force": b.force}),
        |s, ctx| async move { s.click(&ctx, opt_str(&b.reference), opt_str(&b.selector), b.button.as_deref(), b.click_count, b.force).await }).await
}

async fn fill(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>, Json(b): Json<TargetBody>,
) -> Result<Json<Value>, ApiErr> {
    let label = target_label(&b);
    let value = b.value.clone().unwrap_or_default();
    // The ledger keeps the length, never the text: fields often hold credentials.
    run_action(&rt, &auth, &headers, &pid, &sid, "fill", format!("Fill {label}"),
        json!({"ref": b.reference, "selector": b.selector, "value_length": value.chars().count()}),
        |s, ctx| async move { s.fill(&ctx, opt_str(&b.reference), opt_str(&b.selector), &value).await }).await
}

async fn type_text(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>, Json(b): Json<TargetBody>,
) -> Result<Json<Value>, ApiErr> {
    let label = target_label(&b);
    let text = b.text.clone().unwrap_or_default();
    run_action(&rt, &auth, &headers, &pid, &sid, "type", format!("Type into {label}"),
        json!({"ref": b.reference, "selector": b.selector, "text_length": text.chars().count()}),
        |s, ctx| async move { s.type_text(&ctx, opt_str(&b.reference), opt_str(&b.selector), &text).await }).await
}

async fn press(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>, Json(b): Json<TargetBody>,
) -> Result<Json<Value>, ApiErr> {
    let key = b.key.clone().unwrap_or_default();
    run_action(&rt, &auth, &headers, &pid, &sid, "press", format!("Press {key}"),
        json!({"key": key, "ref": b.reference, "selector": b.selector}),
        |s, ctx| async move { s.press(&ctx, &key, opt_str(&b.reference), opt_str(&b.selector)).await }).await
}

async fn select(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>, Json(b): Json<TargetBody>,
) -> Result<Json<Value>, ApiErr> {
    let label = target_label(&b);
    run_action(&rt, &auth, &headers, &pid, &sid, "select", format!("Select in {label}"),
        json!({"ref": b.reference, "selector": b.selector, "values": b.values}),
        |s, ctx| async move { s.select(&ctx, opt_str(&b.reference), opt_str(&b.selector), &b.values).await }).await
}

#[derive(Deserialize, Default)]
struct WaitBody {
    #[serde(default)]
    selector: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    network_idle: bool,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

async fn wait(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>, body: Option<Json<WaitBody>>,
) -> Result<Json<Value>, ApiErr> {
    let b = body.map(|Json(b)| b).unwrap_or_default();
    run_action(&rt, &auth, &headers, &pid, &sid, "wait", "Wait".into(),
        json!({"selector": b.selector, "state": b.state, "network_idle": b.network_idle, "timeout_ms": b.timeout_ms}),
        |s, ctx| async move { s.wait(&ctx, opt_str(&b.selector), b.state.as_deref(), b.network_idle, b.timeout_ms).await }).await
}

#[derive(Deserialize)]
struct EvalBody {
    expression: String,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

async fn evaluate(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>, Json(b): Json<EvalBody>,
) -> Result<Json<Value>, ApiErr> {
    let digest = spidertron_core::auth::hash_token_sha256(&b.expression);
    let shown: String = b.expression.chars().take(4096).collect();
    run_action(&rt, &auth, &headers, &pid, &sid, "eval", "Evaluate JavaScript in the page".into(),
        json!({"expression": shown, "expression_sha256": digest, "expression_length": b.expression.len()}),
        |s, ctx| async move { s.evaluate(&ctx, &b.expression, b.timeout_ms).await }).await
}

#[derive(Deserialize, Default)]
struct SeqQuery {
    #[serde(default)]
    after: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn console(State(rt): State<Arc<NodeRuntime>>, Path((pid, sid)): Path<(String, String)>, Query(q): Query<SeqQuery>) -> Result<Json<Value>, ApiErr> {
    Ok(Json(session(&rt, &pid, &sid)?.console(q.after.unwrap_or(0))))
}

async fn network(State(rt): State<Arc<NodeRuntime>>, Path((pid, sid)): Path<(String, String)>, Query(q): Query<SeqQuery>) -> Result<Json<Value>, ApiErr> {
    Ok(Json(session(&rt, &pid, &sid)?.network(q.after.unwrap_or(0), q.limit.unwrap_or(1000))))
}

async fn dialogs(State(rt): State<Arc<NodeRuntime>>, Path((pid, sid)): Path<(String, String)>) -> Result<Json<Value>, ApiErr> {
    Ok(Json(session(&rt, &pid, &sid)?.dialogs()))
}

async fn actions(State(rt): State<Arc<NodeRuntime>>, Path((pid, sid)): Path<(String, String)>) -> Result<Json<Value>, ApiErr> {
    Ok(Json(session(&rt, &pid, &sid)?.actions()))
}

async fn downloads(State(rt): State<Arc<NodeRuntime>>, Path((pid, sid)): Path<(String, String)>) -> Result<Json<Value>, ApiErr> {
    Ok(Json(session(&rt, &pid, &sid)?.downloads()))
}

async fn download(State(rt): State<Arc<NodeRuntime>>, Path((pid, sid, guid)): Path<(String, String, String)>) -> Result<Json<Value>, ApiErr> {
    let (entry, data) = session(&rt, &pid, &sid)?.download_bytes(&guid).map_err(browser_err)?;
    Ok(Json(json!({"download": entry, "data_base64": data})))
}

#[derive(Deserialize)]
struct DialogBody {
    action: String,
    #[serde(default)]
    prompt_text: Option<String>,
}

async fn dialog(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>, Json(b): Json<DialogBody>,
) -> Result<Json<Value>, ApiErr> {
    let accept = match b.action.as_str() {
        "accept" => true,
        "dismiss" => false,
        _ => return Err(typed_err(StatusCode::BAD_REQUEST, "bad_request", "action is accept or dismiss")),
    };
    run_action(&rt, &auth, &headers, &pid, &sid, "dialog", format!("{} the open dialog", if accept { "Accept" } else { "Dismiss" }),
        json!({"accept": accept}), |s, ctx| async move { s.handle_dialog(&ctx, accept, b.prompt_text.as_deref()).await }).await
}

#[derive(Deserialize)]
struct CookiesBody {
    op: String,
    #[serde(default)]
    urls: Vec<String>,
    #[serde(default)]
    cookie: Option<Value>,
}

async fn cookies(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>, Json(b): Json<CookiesBody>,
) -> Result<Json<Value>, ApiErr> {
    let name = b.cookie.as_ref().and_then(|c| c["name"].as_str()).map(str::to_string);
    let op = b.op.clone();
    run_action(&rt, &auth, &headers, &pid, &sid, "cookies", format!("Cookies: {op}"),
        json!({"op": op, "cookie_name": name, "urls": b.urls}),
        |s, ctx| async move { s.cookies(&ctx, &b.op, &b.urls, b.cookie.as_ref()).await }).await
}

#[derive(Deserialize)]
struct StorageBody {
    op: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    value: Option<String>,
}

async fn storage(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>, Json(b): Json<StorageBody>,
) -> Result<Json<Value>, ApiErr> {
    let kind = b.kind.clone().unwrap_or_else(|| "local".into());
    let op = b.op.clone();
    run_action(&rt, &auth, &headers, &pid, &sid, "storage", format!("{kind}Storage: {op}"),
        json!({"op": op, "kind": kind, "key": b.key, "value_length": b.value.as_ref().map(|v| v.chars().count())}),
        |s, ctx| async move { s.storage(&ctx, &kind, &b.op, b.key.as_deref(), b.value.as_deref()).await }).await
}

async fn list_authenticators(State(rt): State<Arc<NodeRuntime>>, Path((pid, sid)): Path<(String, String)>) -> Result<Json<Value>, ApiErr> {
    let s = session(&rt, &pid, &sid)?;
    Ok(Json(json!({"authenticators": s.summary()["authenticators"]})))
}

async fn add_authenticator(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid)): Path<(String, String)>, body: Option<Json<Value>>,
) -> Result<Json<Value>, ApiErr> {
    let options = body.map(|Json(v)| v).unwrap_or_else(|| json!({}));
    let details = json!({"options": options});
    run_action(&rt, &auth, &headers, &pid, &sid, "webauthn.add_authenticator", "Add a virtual WebAuthn authenticator".into(), details,
        |s, ctx| async move { s.add_authenticator(&ctx, &options).await }).await
}

async fn credentials(State(rt): State<Arc<NodeRuntime>>, Path((pid, sid, aid)): Path<(String, String, String)>) -> Result<Json<Value>, ApiErr> {
    let s = session(&rt, &pid, &sid)?;
    s.credentials(&aid).await.map(Json).map_err(browser_err)
}

async fn authenticator_op(
    State(rt): State<Arc<NodeRuntime>>, Extension(auth): Extension<AuthContext>, headers: HeaderMap,
    Path((pid, sid, aid)): Path<(String, String, String)>, Json(body): Json<Value>,
) -> Result<Json<Value>, ApiErr> {
    let op = body["op"].as_str().unwrap_or_default().to_string();
    // Never the private key.
    let details = json!({"authenticator_id": aid, "op": op, "credential_id": body["credential_id"], "rp_id": body["rp_id"],
        "is_user_verified": body["is_user_verified"]});
    let label = op.clone();
    run_action(&rt, &auth, &headers, &pid, &sid, &format!("webauthn.{label}"), format!("Virtual authenticator: {label}"), details,
        |s, ctx| async move { s.authenticator_op(&ctx, &aid, &op, &body).await }).await
}
