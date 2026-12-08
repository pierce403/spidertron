use crate::events::NodeEvent;
use crate::replay::{send_raw_request_direct, ReplayRequestParams, ReplaySendOutcome};
use crate::wire::WireReadLimits;
use spidertron_core::attribution::{now_ms, TrafficSource};
use spidertron_core::http::{
    decoded_body_view_bounded, find_header_end, header_value, parse_raw_request,
    parse_raw_response, DEFAULT_MAX_DECODED_BYTES,
};
use spidertron_core::sessions::{
    apply_cookie_jar_to_request, apply_token_injection, expand_template_bytes,
    expand_template_string, extract_token_from_response, finalize_session_request_bytes,
    redact_secrets, upsert_raw_header, EnvVar, EnvironmentProfile, MacroStep, SessionProfile,
    SessionRule, SessionWorkspace, SECRET_REDACTED,
};
use spidertron_store::ProjectStore;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::broadcast;

const META_SESSIONS_PREFIX: &str = "sessions_workspace:";
pub const CAPTURED_JWT_KEY_ENV_ID: &str = "captured-jwt-signing-keys";

#[derive(Default)]
struct RefreshState {
    generation: u64,
    refresh_count: u64,
}

#[derive(Default)]
pub struct SessionCoordinator {
    locks: Mutex<HashMap<(String, String), Arc<tokio::sync::Mutex<RefreshState>>>>,
    store_mu: Mutex<()>,
}

static GLOBAL_COORDINATOR: OnceLock<Arc<SessionCoordinator>> = OnceLock::new();

pub fn global_session_coordinator() -> Arc<SessionCoordinator> {
    Arc::clone(GLOBAL_COORDINATOR.get_or_init(|| Arc::new(SessionCoordinator::default())))
}

impl SessionCoordinator {
    fn lock_for(&self, project_id: &str, session_id: &str) -> Arc<tokio::sync::Mutex<RefreshState>> {
        let mut map = self.locks.lock().unwrap();
        Arc::clone(
            map.entry((project_id.to_string(), session_id.to_string()))
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(RefreshState::default()))),
        )
    }

    pub async fn refresh_count_for(&self, project_id: &str, session_id: &str) -> u64 {
        let lock = self.lock_for(project_id, session_id);
        let guard = lock.lock().await;
        guard.refresh_count
    }

    /// Atomically read-modify-write the project's `SessionWorkspace` in `ProjectStore` so
    /// concurrent identities running in parallel never clobber each other's cookie jars or tokens.
    pub fn update_session_state(
        &self,
        store: &dyn ProjectStore,
        project_id: &str,
        session_id: &str,
        mutate: impl FnOnce(&mut SessionProfile),
    ) -> Result<(), String> {
        let _g = self.store_mu.lock().unwrap();
        let mut ws = load_session_workspace(store, project_id);
        let sess = ws
            .sessions
            .iter_mut()
            .find(|s| s.id == session_id)
            .ok_or_else(|| format!("session '{session_id}' not found"))?;
        mutate(sess);
        save_session_workspace_raw(store, project_id, &ws)
    }
}

pub fn load_session_workspace(store: &dyn ProjectStore, project_id: &str) -> SessionWorkspace {
    let key = format!("{META_SESSIONS_PREFIX}{project_id}");
    store
        .get_meta(&key)
        .ok()
        .flatten()
        .and_then(|json| serde_json::from_str::<SessionWorkspace>(&json).ok())
        .unwrap_or_default()
}

fn load_session_workspace_checked(store: &dyn ProjectStore, project_id: &str) -> Result<SessionWorkspace, String> {
    let key = format!("{META_SESSIONS_PREFIX}{project_id}");
    let json = store.get_meta(&key).map_err(|_| "project secret storage is unavailable")?;
    json.map(|text| serde_json::from_str(&text).map_err(|_| "project secret storage is malformed".to_string()))
        .unwrap_or_else(|| Ok(SessionWorkspace::default()))
}

/// Import one captured PEM into the existing redacted project workspace. The dedicated
/// environment is disabled, so a session template cannot accidentally expand the key.
pub fn save_captured_jwt_key(
    store: &dyn ProjectStore,
    project_id: &str,
    name: &str,
    key: &[u8],
) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
        return Err("key name must be 1-64 ASCII letters, digits, underscores or dashes".into());
    }
    if key.len() > 64 * 1024 {
        return Err("captured private key exceeds 64 KiB".into());
    }
    let value = std::str::from_utf8(key).map_err(|_| "captured key is not UTF-8 PEM")?;
    let coord = global_session_coordinator();
    let _guard = coord.store_mu.lock().unwrap();
    let mut workspace = load_session_workspace_checked(store, project_id)?;
    if workspace.environments.iter().filter(|e| e.id == CAPTURED_JWT_KEY_ENV_ID).count() > 1 {
        return Err("project signing-key environment is ambiguous".into());
    }
    if !workspace.environments.iter().any(|e| e.id == CAPTURED_JWT_KEY_ENV_ID) {
        workspace.environments.push(EnvironmentProfile {
            id: CAPTURED_JWT_KEY_ENV_ID.into(),
            name: "Captured JWT signing keys".into(),
            enabled: false,
            priority: 1000,
            vars: Vec::new(),
        });
    }
    let environment = workspace.environments.iter_mut().find(|e| e.id == CAPTURED_JWT_KEY_ENV_ID).expect("created above");
    environment.enabled = false;
    for saved in &mut environment.vars {
        saved.is_secret = true;
    }
    if environment.vars.iter().any(|v| v.key == name) {
        return Err("a captured signing key with that name already exists".into());
    }
    if environment.vars.len() >= 64 {
        return Err("project captured signing-key limit reached".into());
    }
    environment.vars.push(EnvVar { key: name.into(), value: value.into(), is_secret: true });
    save_session_workspace_raw(store, project_id, &workspace)
}

/// Resolve a project key only for signing. API reads continue to use `redacted()`.
pub fn captured_jwt_key(store: &dyn ProjectStore, project_id: &str, name: &str) -> Result<Vec<u8>, String> {
    let workspace = load_session_workspace_checked(store, project_id)?;
    let mut environments = workspace.environments.iter().filter(|e| e.id == CAPTURED_JWT_KEY_ENV_ID);
    let environment = environments.next().ok_or("captured signing key not found")?;
    if environments.next().is_some() {
        return Err("project signing-key environment is ambiguous".into());
    }
    let mut keys = environment.vars.iter().filter(|v| v.key == name && v.is_secret);
    let key = keys.next().ok_or("captured signing key not found")?;
    if keys.next().is_some() || key.value.len() > 64 * 1024 || key.value == SECRET_REDACTED {
        return Err("project signing key is invalid or ambiguous".into());
    }
    Ok(key.value.as_bytes().to_vec())
}

pub fn save_session_workspace_raw(
    store: &dyn ProjectStore,
    project_id: &str,
    ws: &SessionWorkspace,
) -> Result<(), String> {
    let key = format!("{META_SESSIONS_PREFIX}{project_id}");
    let json = serde_json::to_string(ws).map_err(|e| e.to_string())?;
    store.set_meta(&key, &json).map_err(|e| e.to_string())
}

/// Save a `SessionWorkspace` from API/CLI input while preserving any previously stored secret
/// values echoed back as `<REDACTED>`.
pub fn save_session_workspace_preserving_secrets(
    store: &dyn ProjectStore,
    project_id: &str,
    mut incoming: SessionWorkspace,
) -> Result<SessionWorkspace, String> {
    let coord = global_session_coordinator();
    let _g = coord.store_mu.lock().unwrap();
    let existing = load_session_workspace(store, project_id);

    for env in &mut incoming.environments {
        if env.id == CAPTURED_JWT_KEY_ENV_ID {
            // This dedicated project key store must never become an active template source or
            // have its secret flag cleared by a workspace round trip.
            env.enabled = false;
            for key in &mut env.vars {
                key.is_secret = true;
            }
        }
        if let Some(prev_env) = existing.environments.iter().find(|e| e.id == env.id) {
            for v in &mut env.vars {
                if v.value == SECRET_REDACTED {
                    if let Some(pv) = prev_env.vars.iter().find(|x| x.key == v.key) {
                        v.value = pv.value.clone();
                    }
                }
            }
        }
    }
    for sess in &mut incoming.sessions {
        if let Some(prev_s) = existing.sessions.iter().find(|s| s.id == sess.id) {
            for v in &mut sess.vars {
                if v.value == SECRET_REDACTED {
                    if let Some(pv) = prev_s.vars.iter().find(|x| x.key == v.key) {
                        v.value = pv.value.clone();
                    }
                }
            }
            for c in &mut sess.cookie_jar.cookies {
                if c.value == SECRET_REDACTED {
                    if let Some(pc) = prev_s
                        .cookie_jar
                        .cookies
                        .iter()
                        .find(|x| x.name == c.name && x.domain == c.domain && x.path == c.path)
                    {
                        c.value = pc.value.clone();
                    }
                }
            }
        }
    }

    save_session_workspace_raw(store, project_id, &incoming)?;
    Ok(incoming.redacted())
}

fn ingest_response_cookies(
    store: &dyn ProjectStore,
    project_id: &str,
    session_id: &str,
    req_host: &str,
    req_path: &str,
    resp_raw: &[u8],
) -> Vec<String> {
    let Ok(parsed) = parse_raw_response(resp_raw) else {
        return Vec::new();
    };
    let set_cookies: Vec<String> = parsed
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
        .map(|h| h.value.clone())
        .collect();
    if set_cookies.is_empty() {
        return Vec::new();
    }
    let ts = now_ms();
    let mut traces = Vec::new();
    let _ = global_session_coordinator().update_session_state(store, project_id, session_id, |sess| {
        for sc in &set_cookies {
            if let Some(t) = sess.cookie_jar.ingest_set_cookie(sc, req_host, req_path, ts) {
                traces.push(format!("session.{t}"));
            }
        }
    });
    traces
}

async fn run_macro_steps(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    project_id: &str,
    session_id: &str,
    phase: &str,
    steps: &[MacroStep],
    base_params: &ReplayRequestParams,
    limits: WireReadLimits,
) -> Result<Vec<String>, String> {
    let mut traces = Vec::new();
    for step in steps {
        let ws = load_session_workspace(store.as_ref(), project_id);
        let sess = ws
            .sessions
            .iter()
            .find(|s| s.id == session_id)
            .ok_or_else(|| format!("session '{session_id}' not found during {phase} macro"))?;
        let vars = ws.resolve_vars(sess);

        let (mut raw_req, exp_tr) =
            expand_template_bytes(step.raw_request_template.as_bytes(), &vars);
        traces.extend(exp_tr);

        let parsed_step = parse_raw_request(&raw_req).ok();
        let step_path = parsed_step
            .as_ref()
            .map(|p| p.path.clone())
            .unwrap_or_else(|| "/".to_string());

        if step.use_cookie_jar {
            let (with_cookies, c_tr) = apply_cookie_jar_to_request(
                &raw_req,
                &sess.cookie_jar,
                &step.target_host,
                &step_path,
                step.use_tls,
                now_ms(),
                &[],
            );
            raw_req = with_cookies;
            traces.extend(c_tr);
        }
        raw_req = finalize_session_request_bytes(&raw_req);

        let mut step_params = ReplayRequestParams {
            project_id: project_id.to_string(),
            target_host: step.target_host.clone(),
            target_port: step.target_port,
            use_tls: step.use_tls,
            raw_request: raw_req,
            auto_content_length: true,
            source: TrafficSource::Replay,
            attribution: base_params.attribution.clone(),
            parent_exchange_id: base_params.parent_exchange_id.clone(),
            run_passive: false,
            connect_ip: base_params.connect_ip.clone(),
            sni_override: base_params.sni_override.clone(),
            protocol: base_params.protocol,
            raw_h2_headers: None,
            session_id: None, // Avoid recursive session execution on macro steps
            protected_fields: Vec::new(),
        };
        step_params.auto_content_length = true;

        let out = send_raw_request_direct(
            Arc::clone(&store),
            events.clone(),
            step_params,
            limits,
            vec![format!("session.{phase}_macro:{}", step.name)],
        )
        .await;

        traces.push(format!(
            "session.{phase}_macro:{}(status={:?})",
            step.name, out.exchange.status_code
        ));

        if !out.error_text.is_empty() && out.exchange.status_code.is_none() {
            return Err(format!(
                "{phase} macro '{}' failed: {}",
                step.name, out.error_text
            ));
        }

        let status = out.exchange.status_code.unwrap_or(0);
        let status_ok = if step.expected_status_codes.is_empty() {
            (200..400).contains(&status)
        } else {
            step.expected_status_codes.contains(&status)
        };
        if !status_ok {
            return Err(format!(
                "{phase} macro '{}' returned unexpected status {status}",
                step.name
            ));
        }

        if step.use_cookie_jar {
            let ck_tr = ingest_response_cookies(
                store.as_ref(),
                project_id,
                session_id,
                &step.target_host,
                &step_path,
                &out.raw_response,
            );
            traces.extend(ck_tr);
        }

        if !step.extractors.is_empty() {
            let refreshed_ws = load_session_workspace(store.as_ref(), project_id);
            let jar_snap = refreshed_ws
                .sessions
                .iter()
                .find(|s| s.id == session_id)
                .map(|s| s.cookie_jar.clone())
                .unwrap_or_default();

            let mut extracted_pairs = Vec::new();
            for ext in &step.extractors {
                match extract_token_from_response(&out.raw_response, &jar_snap, ext) {
                    Some(val) => {
                        extracted_pairs.push((ext.var_name.clone(), val, ext.is_secret));
                        traces.push(format!(
                            "session.extract:{}{}",
                            ext.var_name,
                            if ext.is_secret { "=<REDACTED>" } else { "" }
                        ));
                    }
                    None => {
                        return Err(format!(
                            "{phase} macro '{}' failed to extract required token '{}'",
                            step.name, ext.var_name
                        ));
                    }
                }
            }
            global_session_coordinator().update_session_state(
                store.as_ref(),
                project_id,
                session_id,
                |s| {
                    for (k, v, sec) in extracted_pairs {
                        s.set_var(k, v, sec);
                    }
                },
            )?;
        }
    }
    Ok(traces)
}

fn prepare_request_with_session(
    raw: &[u8],
    ws: &SessionWorkspace,
    sess: &SessionProfile,
    rules: &[&SessionRule],
    host: &str,
    path: &str,
    use_tls: bool,
    protected_fields: &[String],
) -> (Vec<u8>, Vec<String>) {
    let vars = ws.resolve_vars(sess);
    let (mut current, mut traces) = expand_template_bytes(raw, &vars);

    let use_jar = rules.is_empty() || rules.iter().any(|r| r.use_cookie_jar);
    if use_jar {
        let (with_ck, ck_tr) = apply_cookie_jar_to_request(
            &current,
            &sess.cookie_jar,
            host,
            path,
            use_tls,
            now_ms(),
            protected_fields,
        );
        current = with_ck;
        traces.extend(ck_tr);
    }

    let inject_auth = rules.is_empty() || rules.iter().any(|r| r.inject_auth_headers);
    if inject_auth {
        for ah in &sess.auth_headers {
            let val = expand_template_string(&ah.value_template, &vars);
            let (next, tr) = upsert_raw_header(&current, &ah.name, &val, protected_fields);
            current = next;
            if let Some(t) = tr {
                traces.push(t);
            }
        }
    }

    for rule in rules {
        for inj in &rule.inject_targets {
            let (next, tr) = apply_token_injection(&current, inj, &vars, protected_fields);
            current = next;
            if let Some(t) = tr {
                traces.push(t);
            }
        }
    }

    (current, traces)
}

/// Execute a request under a named isolated `session_id` with full cookie-jar management,
/// environment/secret precedence, pre-macros (e.g. rotating CSRF), validity checks,
/// single-flight concurrent recovery (login / OAuth refresh), post-macros, fuzz insertion-point
/// protection, and redacted mutation traces.
pub async fn execute_session_request(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    params: ReplayRequestParams,
    limits: WireReadLimits,
) -> ReplaySendOutcome {
    let session_id = match params.session_id.clone() {
        Some(sid) if !sid.trim().is_empty() => sid,
        _ => return send_raw_request_direct(store, events, params, limits, Vec::new()).await,
    };

    let coord = global_session_coordinator();
    let parsed_orig = parse_raw_request(&params.raw_request).ok();
    let req_path = parsed_orig
        .as_ref()
        .map(|p| p.path.clone())
        .unwrap_or_else(|| "/".to_string());

    let ws_init = load_session_workspace(store.as_ref(), &params.project_id);
    let secrets = ws_init.all_secret_values();
    if !ws_init
        .sessions
        .iter()
        .any(|s| s.id == session_id && s.enabled)
    {
        return send_raw_request_direct(
            store,
            events,
            params,
            limits,
            vec![format!("session.not_found_or_disabled:{session_id}")],
        )
        .await;
    }

    let matching_rules: Vec<SessionRule> = ws_init
        .matching_rules(&session_id, &params.target_host, &req_path)
        .into_iter()
        .cloned()
        .collect();

    let max_retries = matching_rules
        .iter()
        .map(|r| r.max_recovery_retries)
        .max()
        .unwrap_or(1);

    let mut all_traces = vec![format!("session.identity:{session_id}")];
    let mut attempt = 0u32;

    loop {
        // Snapshot current refresh generation BEFORE sending so concurrent expiry uses single-flight lock!
        let gen_before = {
            let lock = coord.lock_for(&params.project_id, &session_id);
            let g = lock.lock().await;
            g.generation
        };

        // 1. Run pre-macros (e.g., fetch fresh rotating CSRF token)
        for rule in &matching_rules {
            if !rule.pre_macro.is_empty() {
                match run_macro_steps(
                    Arc::clone(&store),
                    events.clone(),
                    &params.project_id,
                    &session_id,
                    "pre",
                    &rule.pre_macro,
                    &params,
                    limits,
                )
                .await
                {
                    Ok(tr) => all_traces.extend(tr),
                    Err(err) => {
                        let safe_err = redact_secrets(&err, &secrets);
                        let mut fail_params = params.clone();
                        fail_params.session_id = None;
                        let mut out = synthesize_session_failure(
                            &store,
                            &events,
                            &fail_params,
                            "session_pre_macro",
                            safe_err,
                            all_traces,
                        );
                        out.error_text = redact_secrets(&out.error_text, &secrets);
                        return out;
                    }
                }
            }
        }

        // 2. Prepare request bytes with latest isolated session cookies, env vars, auth headers & injections
        let ws_now = load_session_workspace(store.as_ref(), &params.project_id);
        let sess_now = match ws_now.sessions.iter().find(|s| s.id == session_id) {
            Some(s) => s.clone(),
            None => {
                return send_raw_request_direct(store, events, params, limits, all_traces).await;
            }
        };
        let rule_refs: Vec<&SessionRule> = matching_rules.iter().collect();
        let (prepared_raw, prep_traces) = prepare_request_with_session(
            &params.raw_request,
            &ws_now,
            &sess_now,
            &rule_refs,
            &params.target_host,
            &req_path,
            params.use_tls,
            &params.protected_fields,
        );
        let mut attempt_traces = all_traces.clone();
        attempt_traces.extend(prep_traces);

        // 3. Dispatch request via shared PAR-02/PAR-03 engine
        let mut send_params = params.clone();
        send_params.raw_request = prepared_raw;
        send_params.session_id = None;
        let mut outcome = send_raw_request_direct(
            Arc::clone(&store),
            events.clone(),
            send_params,
            limits,
            attempt_traces.clone(),
        )
        .await;

        // 4. Ingest any response Set-Cookie headers into THIS session's isolated jar
        let use_jar = matching_rules.is_empty() || matching_rules.iter().any(|r| r.use_cookie_jar);
        if use_jar && !outcome.raw_response.is_empty() {
            let ck_tr = ingest_response_cookies(
                store.as_ref(),
                &params.project_id,
                &session_id,
                &params.target_host,
                &req_path,
                &outcome.raw_response,
            );
            all_traces.extend(ck_tr);
        }

        // 5. Evaluate validity checks across matching rules
        let (loc_hdr, body_text) = extract_validity_inputs(&outcome.raw_response);
        let invalid_rule = matching_rules.iter().find_map(|r| {
            let check = r.validity_check.as_ref()?;
            let reason =
                check.is_invalid(outcome.exchange.status_code, loc_hdr.as_deref(), &body_text)?;
            Some((r, reason))
        });

        if let Some((rule, reason)) = invalid_rule {
            if attempt < max_retries && !rule.recovery_macro.is_empty() {
                all_traces.push(format!("session.invalid_detected:{reason}"));
                let lock = coord.lock_for(&params.project_id, &session_id);
                let mut state_guard = lock.lock().await;
                if state_guard.generation > gen_before {
                    // Another concurrent worker already refreshed this identity's credentials!
                    all_traces.push("session.reused_fresh_credentials".to_string());
                } else {
                    match run_macro_steps(
                        Arc::clone(&store),
                        events.clone(),
                        &params.project_id,
                        &session_id,
                        "recovery",
                        &rule.recovery_macro,
                        &params,
                        limits,
                    )
                    .await
                    {
                        Ok(tr) => {
                            state_guard.generation += 1;
                            state_guard.refresh_count += 1;
                            all_traces.push("session.single_flight_refresh".to_string());
                            all_traces.extend(tr);
                        }
                        Err(err) => {
                            let safe_err = redact_secrets(
                                &format!("session recovery failed ({reason}): {err}"),
                                &secrets,
                            );
                            return synthesize_session_failure(
                                &store,
                                &events,
                                &params,
                                "session_recovery",
                                safe_err,
                                all_traces,
                            );
                        }
                    }
                }
                drop(state_guard);
                attempt += 1;
                continue;
            }
            if attempt >= max_retries && !rule.recovery_macro.is_empty() {
                let safe_err = redact_secrets(
                    &format!("session remained invalid after {attempt} recovery attempt(s): {reason}"),
                    &secrets,
                );
                outcome.error_text = safe_err;
                outcome.exchange.attempt_state = "failed".to_string();
                outcome.exchange.failure_stage = "session_recovery".to_string();
                return outcome;
            }
        }

        // 6. Run post-request-effect macros (e.g. verification/side-effect confirmation fetch)
        for rule in &matching_rules {
            if !rule.post_macro.is_empty() {
                if let Err(err) = run_macro_steps(
                    Arc::clone(&store),
                    events.clone(),
                    &params.project_id,
                    &session_id,
                    "post",
                    &rule.post_macro,
                    &params,
                    limits,
                )
                .await
                {
                    let safe_err = redact_secrets(&err, &secrets);
                    outcome.error_text = safe_err;
                    outcome.exchange.failure_stage = "session_post_macro".to_string();
                }
            }
        }

        return outcome;
    }
}

fn extract_validity_inputs(resp_raw: &[u8]) -> (Option<String>, String) {
    let Ok(parsed) = parse_raw_response(resp_raw) else {
        return (None, String::from_utf8_lossy(resp_raw).to_string());
    };
    let loc = header_value(&parsed.headers, "location").map(|s| s.to_string());
    let body_off = find_header_end(resp_raw)
        .map(|(_, o, _)| o)
        .unwrap_or(resp_raw.len());
    let decoded =
        decoded_body_view_bounded(resp_raw, &parsed.headers, body_off, DEFAULT_MAX_DECODED_BYTES);
    (loc, String::from_utf8_lossy(&decoded.bytes).to_string())
}

fn synthesize_session_failure(
    store: &Arc<dyn ProjectStore>,
    events: &broadcast::Sender<NodeEvent>,
    params: &ReplayRequestParams,
    failure_stage: &str,
    error_text: String,
    transforms: Vec<String>,
) -> ReplaySendOutcome {
    let parsed_req = parse_raw_request(&params.raw_request).ok();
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
    let scheme = if params.use_tls { "https" } else { "http" }.to_string();
    let id = spidertron_core::attribution::new_id();
    let new_ex = spidertron_store::NewExchange {
        id: id.clone(),
        project_id: params.project_id.clone(),
        scheme: scheme.clone(),
        host: params.target_host.clone(),
        port: params.target_port,
        method: method.clone(),
        path: path.clone(),
        query: query.clone(),
        http_version: "HTTP/1.1".into(),
        status_code: None,
        content_type: String::new(),
        duration_ms: 0,
        req_raw: params.raw_request.clone(),
        resp_raw: Vec::new(),
        req_original_raw: Vec::new(),
        resp_original_raw: Vec::new(),
        interim_responses_raw: Vec::new(),
        req_headers: parsed_req.map(|p| p.headers).unwrap_or_default(),
        resp_headers: Vec::new(),
        source: params.source.clone(),
        attribution: params.attribution.clone(),
        parent_exchange_id: params.parent_exchange_id.clone(),
        in_scope: true,
        intercepted: false,
        modified: false,
        is_websocket: false,
        tags: vec!["session-error".to_string()],
        notes: String::new(),
        error_text: error_text.clone(),
        attempt_state: "failed".to_string(),
        failure_stage: failure_stage.to_string(),
        transforms: transforms.clone(),
        truncated: false,
        created_at_ms: now_ms(),
    };
    let summary = store
        .insert_exchange(&new_ex)
        .map(|s| {
            let _ = events.send(NodeEvent::ExchangeRecorded(s.clone()));
            s
        })
        .unwrap_or_else(|_| spidertron_store::ExchangeSummary {
            id,
            project_id: params.project_id.clone(),
            sequence_num: 0,
            scheme,
            host: params.target_host.clone(),
            port: params.target_port,
            method,
            path,
            query,
            http_version: "HTTP/1.1".into(),
            status_code: None,
            content_type: String::new(),
            req_len: params.raw_request.len() as i64,
            resp_len: 0,
            duration_ms: 0,
            source: params.source.clone(),
            actor_name: params.attribution.actor_name.clone(),
            actor_kind: params.attribution.actor_kind.clone(),
            attribution_basis: params.attribution.basis,
            task_id: params.attribution.task_id.clone(),
            parent_exchange_id: params.parent_exchange_id.clone(),
            in_scope: true,
            intercepted: false,
            modified: false,
            is_websocket: false,
            tags: vec!["session-error".to_string()],
            notes: String::new(),
            error_text: error_text.clone(),
            attempt_state: "failed".to_string(),
            failure_stage: failure_stage.to_string(),
            transforms,
            truncated: false,
            created_at_ms: now_ms(),
        });

    ReplaySendOutcome {
        exchange: summary,
        raw_request: params.raw_request.clone(),
        raw_response: Vec::new(),
        interim_responses: Vec::new(),
        error_text,
    }
}
