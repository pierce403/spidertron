use crate::events::NodeEvent;
use crate::h2_transport::{format_h2_response_reconstructed, http1_raw_to_h2_spec};
use crate::replay::{send_raw_request, ReplayRequestParams};
use crate::transport::{connect_target, load_project_routing_config, TargetEndpoint};
use crate::wire::{read_raw_http_response_detailed, WireReadLimits};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, TrafficSource};
use spidertron_core::http::{
    header_value, parse_raw_request, parse_raw_response, recalculate_content_length_with_trace,
    RawHeader,
};
use spidertron_core::replay_groups::{
    GroupExecutionMode, ReplayCollection, ReplayGroupRunResult, ReplayGroupStep,
    ReplayGroupStepResult,
};
use spidertron_core::scope::is_in_scope;
use spidertron_core::sessions::{extract_token_from_response, CookieJar};
use spidertron_store::{NewExchange, ProjectStore};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::AsyncWriteExt;
use tokio::sync::{broadcast, Barrier};

const META_REPLAY_GROUPS_PREFIX: &str = "replay_groups:";

pub fn load_replay_collections(store: &dyn ProjectStore, project_id: &str) -> Vec<ReplayCollection> {
    store
        .get_meta(&format!("{META_REPLAY_GROUPS_PREFIX}{project_id}"))
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<Vec<ReplayCollection>>(&s).ok())
        .unwrap_or_default()
}

pub fn save_replay_collections(
    store: &dyn ProjectStore,
    project_id: &str,
    items: &[ReplayCollection],
) -> Result<(), String> {
    let json = serde_json::to_string(items).map_err(|e| e.to_string())?;
    store
        .set_meta(&format!("{META_REPLAY_GROUPS_PREFIX}{project_id}"), &json)
        .map_err(|e| e.to_string())
}

fn decode_step_bytes(step: &ReplayGroupStep) -> Result<Vec<u8>, String> {
    if let Some(ref b64) = step.raw_request_base64 {
        if !b64.is_empty() {
            return STANDARD
                .decode(b64)
                .map_err(|e| format!("invalid base64 in step '{}': {e}", step.name));
        }
    }
    Ok(step.raw_request_text.as_bytes().to_vec())
}

/// Byte-safe `{{var}}` substitution preserving any non-UTF8 bytes outside placeholders.
fn interpolate_bytes(raw: &[u8], vars: &HashMap<String, String>) -> Vec<u8> {
    if vars.is_empty() {
        return raw.to_vec();
    }
    let mut out = raw.to_vec();
    for (k, v) in vars {
        let needle = format!("{{{{{k}}}}}").into_bytes();
        let rep = v.as_bytes();
        if needle.is_empty() {
            continue;
        }
        let mut next = Vec::with_capacity(out.len());
        let mut pos = 0usize;
        while pos < out.len() {
            if pos + needle.len() <= out.len() && &out[pos..pos + needle.len()] == needle.as_slice() {
                next.extend_from_slice(rep);
                pos += needle.len();
            } else {
                next.push(out[pos]);
                pos += 1;
            }
        }
        out = next;
    }
    out
}

fn ingest_response_cookies(resp_raw: &[u8], host: &str, path: &str, jar: &mut CookieJar) {
    if let Ok(parsed) = parse_raw_response(resp_raw) {
        for h in &parsed.headers {
            if h.name.eq_ignore_ascii_case("set-cookie") {
                jar.ingest_set_cookie(&h.value, host, path, now_ms());
            }
        }
    }
}

fn persist_group_exchange(
    store: &Arc<dyn ProjectStore>,
    events: &broadcast::Sender<NodeEvent>,
    project_id: &str,
    step: &ReplayGroupStep,
    req_raw: Vec<u8>,
    resp_raw: Vec<u8>,
    http_version: &str,
    duration_ms: i64,
    attribution: &ActorAttribution,
    transforms: Vec<String>,
    error_text: String,
    attempt_state: &str,
    failure_stage: &str,
) -> String {
    let exchange_id = new_id();
    let parsed_req = parse_raw_request(&req_raw).ok();
    let parsed_resp = parse_raw_response(&resp_raw).ok();
    let method = parsed_req
        .as_ref()
        .map(|r| r.method.clone())
        .unwrap_or_else(|| "RAW".into());
    let path = parsed_req
        .as_ref()
        .map(|r| r.path.clone())
        .unwrap_or_else(|| "/".into());
    let query = parsed_req
        .as_ref()
        .map(|r| r.query.clone())
        .unwrap_or_default();
    let req_headers = parsed_req.map(|r| r.headers).unwrap_or_default();
    let status_code = parsed_resp.as_ref().map(|r| r.status_code);
    let resp_headers = parsed_resp.map(|r| r.headers).unwrap_or_default();
    let content_type = header_value(&resp_headers, "content-type")
        .unwrap_or("")
        .to_string();
    let scheme = if step.use_tls { "https" } else { "http" };
    let scope_rules = store.list_scope_rules(project_id).unwrap_or_default();
    let in_scope = is_in_scope(&scope_rules, scheme, &step.target_host, step.target_port, &path, true);

    let ex = NewExchange {
        id: exchange_id.clone(),
        project_id: project_id.to_string(),
        scheme: scheme.into(),
        host: step.target_host.clone(),
        port: step.target_port,
        method,
        path,
        query,
        http_version: http_version.into(),
        status_code,
        content_type,
        duration_ms,
        req_raw,
        resp_raw,
        req_original_raw: Vec::new(),
        resp_original_raw: Vec::new(),
        interim_responses_raw: Vec::new(),
        req_headers,
        resp_headers,
        source: TrafficSource::Replay,
        attribution: attribution.clone(),
        parent_exchange_id: None,
        in_scope,
        intercepted: false,
        modified: false,
        is_websocket: false,
        tags: vec!["replay_group".into()],
        notes: format!("Replay group step: {}", step.name),
        error_text,
        attempt_state: attempt_state.into(),
        failure_stage: failure_stage.into(),
        transforms,
        truncated: false,
        created_at_ms: now_ms(),
    };
    if let Ok(saved) = store.insert_exchange(&ex) {
        let _ = events.send(NodeEvent::ExchangeRecorded(saved));
    }
    exchange_id
}

pub async fn execute_replay_group(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    project_id: &str,
    collection: &ReplayCollection,
    attribution: ActorAttribution,
    session_id: Option<String>,
) -> Result<ReplayGroupRunResult, String> {
    collection.validate()?;
    // Three of the four modes open their own connections, so a confined agent is checked
    // against every step before anything is sent.
    for step in &collection.steps {
        let raw = decode_step_bytes(step).unwrap_or_default();
        let path = crate::agent_scope::raw_request_path(&raw);
        let scheme = if step.use_tls { "https" } else { "http" };
        if let Some(reason) = crate::agent_scope::agent_scope_violation(
            store.as_ref(), project_id, &attribution, scheme, &step.target_host, step.target_port, &path,
        ) {
            return Err(reason);
        }
    }
    match collection.execution_mode {
        GroupExecutionMode::SequentialSeparate => {
            run_sequential_separate(store, events, project_id, collection, attribution, session_id)
                .await
        }
        GroupExecutionMode::SequentialSingleConnection => {
            run_sequential_single_connection(store, events, project_id, collection, attribution)
                .await
        }
        GroupExecutionMode::ParallelLastByteSync => {
            run_parallel_last_byte_sync(store, events, project_id, collection, attribution).await
        }
        GroupExecutionMode::ParallelH2SinglePacket => {
            run_parallel_h2_single_packet(store, events, project_id, collection, attribution).await
        }
    }
}

async fn run_sequential_separate(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    project_id: &str,
    collection: &ReplayCollection,
    attribution: ActorAttribution,
    session_id: Option<String>,
) -> Result<ReplayGroupRunResult, String> {
    let run_start = Instant::now();
    let mut vars: HashMap<String, String> = HashMap::new();
    let mut jar = CookieJar::default();
    let mut results = Vec::with_capacity(collection.steps.len());
    let mut prev_status: Option<u16> = None;
    let mut executed = 0usize;

    for (idx, step) in collection.steps.iter().enumerate() {
        let cond_ok = match (step.require_prev_status_min, step.require_prev_status_max) {
            (None, None) => true,
            (min_s, max_s) => match prev_status {
                Some(code) => {
                    min_s.map(|m| code >= m).unwrap_or(true)
                        && max_s.map(|m| code <= m).unwrap_or(true)
                }
                None => false,
            },
        };
        if !cond_ok {
            results.push(ReplayGroupStepResult {
                step_index: idx,
                step_id: step.id.clone(),
                step_name: step.name.clone(),
                skipped: true,
                exchange_id: None,
                status_code: None,
                connection_id: String::new(),
                gate_released_at_us: run_start.elapsed().as_micros() as u64,
                completed_at_us: run_start.elapsed().as_micros() as u64,
                duration_ms: 0,
                extracted_vars: HashMap::new(),
                error_text: "skipped due to previous step status condition".into(),
            });
            continue;
        }

        let base_raw = decode_step_bytes(step)?;
        let mut req_raw = interpolate_bytes(&base_raw, &vars);
        if step.auto_content_length {
            req_raw = recalculate_content_length_with_trace(&req_raw).0;
        }
        let gate_us = run_start.elapsed().as_micros() as u64;
        let outcome = send_raw_request(
            Arc::clone(&store),
            events.clone(),
            ReplayRequestParams {
                project_id: project_id.to_string(),
                target_host: step.target_host.clone(),
                target_port: step.target_port,
                use_tls: step.use_tls,
                raw_request: req_raw,
                auto_content_length: step.auto_content_length,
                source: TrafficSource::Replay,
                attribution: attribution.clone(),
                parent_exchange_id: None,
                run_passive: true,
                connect_ip: step.connect_ip.clone(),
                sni_override: step.sni_override.clone(),
                protocol: step.protocol,
                raw_h2_headers: None,
                session_id: session_id.clone(),
                protected_fields: Vec::new(),
            },
        )
        .await;
        let done_us = run_start.elapsed().as_micros() as u64;
        executed += 1;

        let req_path = outcome.exchange.path.clone();
        ingest_response_cookies(&outcome.raw_response, &step.target_host, &req_path, &mut jar);
        let mut extracted = HashMap::new();
        for ext in &step.extractors {
            if let Some(val) = extract_token_from_response(&outcome.raw_response, &jar, ext) {
                vars.insert(ext.var_name.clone(), val.clone());
                extracted.insert(ext.var_name.clone(), val);
            }
        }
        prev_status = outcome.exchange.status_code;
        let had_err = !outcome.error_text.is_empty();

        results.push(ReplayGroupStepResult {
            step_index: idx,
            step_id: step.id.clone(),
            step_name: step.name.clone(),
            skipped: false,
            exchange_id: Some(outcome.exchange.id.clone()),
            status_code: outcome.exchange.status_code,
            connection_id: format!("sep-{idx}"),
            gate_released_at_us: gate_us,
            completed_at_us: done_us,
            duration_ms: outcome.exchange.duration_ms,
            extracted_vars: extracted,
            error_text: outcome.error_text,
        });

        if had_err && collection.stop_on_failure {
            break;
        }
    }

    Ok(ReplayGroupRunResult {
        collection_id: collection.id.clone(),
        collection_name: collection.name.clone(),
        execution_mode: collection.execution_mode,
        total_steps: collection.steps.len(),
        executed_steps: executed,
        sync_spread_us: None,
        final_vars: vars,
        results,
    })
}

async fn run_sequential_single_connection(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    project_id: &str,
    collection: &ReplayCollection,
    attribution: ActorAttribution,
) -> Result<ReplayGroupRunResult, String> {
    let run_start = Instant::now();
    let first = &collection.steps[0];
    let routing = load_project_routing_config(store.as_ref(), project_id);
    let ep = TargetEndpoint {
        host: first.target_host.clone(),
        port: first.target_port,
        use_tls: first.use_tls,
        connect_ip_override: first.connect_ip.clone(),
        sni_override: first.sni_override.clone(),
        alpn_protocols: vec![b"http/1.1".to_vec()],
    };
    let mut connected = connect_target(&ep, &routing, None)
        .await
        .map_err(|e| format!("single-connection connect failed: {e}"))?;
    let conn_id = format!("single-conn-{}", new_id());
    let mut leftover = Vec::new();
    let mut vars: HashMap<String, String> = HashMap::new();
    let mut jar = CookieJar::default();
    let mut results = Vec::with_capacity(collection.steps.len());
    let mut executed = 0usize;

    for (idx, step) in collection.steps.iter().enumerate() {
        let base_raw = decode_step_bytes(step)?;
        let mut req_raw = interpolate_bytes(&base_raw, &vars);
        if step.auto_content_length {
            req_raw = recalculate_content_length_with_trace(&req_raw).0;
        }
        let method = parse_raw_request(&req_raw)
            .map(|r| r.method)
            .unwrap_or_else(|_| "GET".into());
        let gate_us = run_start.elapsed().as_micros() as u64;
        let t0 = Instant::now();
        let write_res = connected.stream.write_all(&req_raw).await;
        if let Err(e) = write_res {
            let err = format!("single-connection write failed at step {idx}: {e}");
            let eid = persist_group_exchange(
                &store,
                &events,
                project_id,
                step,
                req_raw,
                Vec::new(),
                "HTTP/1.1",
                t0.elapsed().as_millis() as i64,
                &attribution,
                vec!["replay_group.single_connection".into()],
                err.clone(),
                "failed",
                "upstream_write",
            );
            results.push(ReplayGroupStepResult {
                step_index: idx,
                step_id: step.id.clone(),
                step_name: step.name.clone(),
                skipped: false,
                exchange_id: Some(eid),
                status_code: None,
                connection_id: conn_id.clone(),
                gate_released_at_us: gate_us,
                completed_at_us: run_start.elapsed().as_micros() as u64,
                duration_ms: t0.elapsed().as_millis() as i64,
                extracted_vars: HashMap::new(),
                error_text: err,
            });
            break;
        }
        let _ = connected.stream.flush().await;
        let read_res = read_raw_http_response_detailed(
            &mut connected.stream,
            &mut leftover,
            &method,
            WireReadLimits::default(),
        )
        .await;
        let dur_ms = t0.elapsed().as_millis() as i64;
        let done_us = run_start.elapsed().as_micros() as u64;
        executed += 1;

        match read_res {
            Ok(msg) => {
                let status = parse_raw_response(&msg.raw).ok().map(|r| r.status_code);
                let req_path = parse_raw_request(&req_raw)
                    .map(|r| r.path)
                    .unwrap_or_else(|_| "/".into());
                ingest_response_cookies(&msg.raw, &step.target_host, &req_path, &mut jar);
                let mut extracted = HashMap::new();
                for ext in &step.extractors {
                    if let Some(val) = extract_token_from_response(&msg.raw, &jar, ext) {
                        vars.insert(ext.var_name.clone(), val.clone());
                        extracted.insert(ext.var_name.clone(), val);
                    }
                }
                let eid = persist_group_exchange(
                    &store,
                    &events,
                    project_id,
                    step,
                    req_raw,
                    msg.raw,
                    "HTTP/1.1",
                    dur_ms,
                    &attribution,
                    vec!["replay_group.single_connection".into()],
                    String::new(),
                    "completed",
                    "",
                );
                results.push(ReplayGroupStepResult {
                    step_index: idx,
                    step_id: step.id.clone(),
                    step_name: step.name.clone(),
                    skipped: false,
                    exchange_id: Some(eid),
                    status_code: status,
                    connection_id: conn_id.clone(),
                    gate_released_at_us: gate_us,
                    completed_at_us: done_us,
                    duration_ms: dur_ms,
                    extracted_vars: extracted,
                    error_text: String::new(),
                });
            }
            Err(e) => {
                let err = format!("single-connection read failed at step {idx}: {e}");
                let eid = persist_group_exchange(
                    &store,
                    &events,
                    project_id,
                    step,
                    req_raw,
                    Vec::new(),
                    "HTTP/1.1",
                    dur_ms,
                    &attribution,
                    vec!["replay_group.single_connection".into()],
                    err.clone(),
                    "failed",
                    "upstream_read",
                );
                results.push(ReplayGroupStepResult {
                    step_index: idx,
                    step_id: step.id.clone(),
                    step_name: step.name.clone(),
                    skipped: false,
                    exchange_id: Some(eid),
                    status_code: None,
                    connection_id: conn_id.clone(),
                    gate_released_at_us: gate_us,
                    completed_at_us: done_us,
                    duration_ms: dur_ms,
                    extracted_vars: HashMap::new(),
                    error_text: err,
                });
                break;
            }
        }
    }

    Ok(ReplayGroupRunResult {
        collection_id: collection.id.clone(),
        collection_name: collection.name.clone(),
        execution_mode: collection.execution_mode,
        total_steps: collection.steps.len(),
        executed_steps: executed,
        sync_spread_us: None,
        final_vars: vars,
        results,
    })
}

/// True HTTP/1.1 Last-Byte Synchronization: connects all N sockets in parallel, flushes `raw[..len-1]`
/// on every socket, synchronizes all N tasks at a `Barrier`, and releases the final byte simultaneously!
async fn run_parallel_last_byte_sync(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    project_id: &str,
    collection: &ReplayCollection,
    attribution: ActorAttribution,
) -> Result<ReplayGroupRunResult, String> {
    let n = collection.steps.len();
    let barrier = Arc::new(Barrier::new(n));
    let run_start = Instant::now();
    let routing = Arc::new(load_project_routing_config(store.as_ref(), project_id));
    let mut handles = Vec::with_capacity(n);

    for (idx, step) in collection.steps.iter().cloned().enumerate() {
        let store_c = Arc::clone(&store);
        let events_c = events.clone();
        let pid_c = project_id.to_string();
        let attr_c = attribution.clone();
        let bar_c = Arc::clone(&barrier);
        let routing_c = Arc::clone(&routing);

        handles.push(tokio::spawn(async move {
            let mut req_raw = decode_step_bytes(&step).unwrap_or_default();
            if step.auto_content_length {
                req_raw = recalculate_content_length_with_trace(&req_raw).0;
            }
            let conn_id = format!("last-byte-conn-{idx}-{}", &new_id()[..8]);
            let ep = TargetEndpoint {
                host: step.target_host.clone(),
                port: step.target_port,
                use_tls: step.use_tls,
                connect_ip_override: step.connect_ip.clone(),
                sni_override: step.sni_override.clone(),
                alpn_protocols: vec![b"http/1.1".to_vec()],
            };

            let mut conn = match connect_target(&ep, &routing_c, None).await {
                Ok(c) => Some(c),
                Err(e) => {
                    // Always hit barrier so sibling race tasks never deadlock!
                    bar_c.wait().await;
                    let gate_us = run_start.elapsed().as_micros() as u64;
                    let err = format!("connect error: {e}");
                    let eid = persist_group_exchange(
                        &store_c,
                        &events_c,
                        &pid_c,
                        &step,
                        req_raw,
                        Vec::new(),
                        "HTTP/1.1",
                        0,
                        &attr_c,
                        vec!["replay_group.last_byte_sync".into()],
                        err.clone(),
                        "failed",
                        "upstream_connect",
                    );
                    return ReplayGroupStepResult {
                        step_index: idx,
                        step_id: step.id,
                        step_name: step.name,
                        skipped: false,
                        exchange_id: Some(eid),
                        status_code: None,
                        connection_id: conn_id,
                        gate_released_at_us: gate_us,
                        completed_at_us: run_start.elapsed().as_micros() as u64,
                        duration_ms: 0,
                        extracted_vars: HashMap::new(),
                        error_text: err,
                    };
                }
            };

            // Stage 1: write all bytes EXCEPT the final 1 byte BEFORE waiting at the race barrier!
            let mut prefix_err = None;
            if let Some(ref mut c) = conn {
                if req_raw.len() > 1 {
                    if let Err(e) = c.stream.write_all(&req_raw[..req_raw.len() - 1]).await {
                        prefix_err = Some(format!("prefix write error: {e}"));
                    } else {
                        let _ = c.stream.flush().await;
                    }
                }
            }

            // Stage 2: Synchronize ALL N connections at the release gate!
            bar_c.wait().await;
            let gate_us = run_start.elapsed().as_micros() as u64;
            let t0 = Instant::now();

            // Stage 3: Release the final byte simultaneously!
            let mut c = conn.unwrap();
            let mut error_text = prefix_err.unwrap_or_default();
            let mut resp_bytes = Vec::new();
            let mut status_code = None;
            let mut state = "completed";
            let mut stage = "";

            if error_text.is_empty() && !req_raw.is_empty() {
                let tail = &req_raw[req_raw.len() - 1..];
                if let Err(e) = c.stream.write_all(tail).await {
                    error_text = format!("final-byte write error: {e}");
                    state = "failed";
                    stage = "upstream_write";
                } else {
                    let _ = c.stream.flush().await;
                    let method = parse_raw_request(&req_raw)
                        .map(|r| r.method)
                        .unwrap_or_else(|_| "GET".into());
                    let mut leftover = Vec::new();
                    match read_raw_http_response_detailed(
                        &mut c.stream,
                        &mut leftover,
                        &method,
                        WireReadLimits::default(),
                    )
                    .await
                    {
                        Ok(msg) => {
                            status_code = parse_raw_response(&msg.raw).ok().map(|r| r.status_code);
                            resp_bytes = msg.raw;
                        }
                        Err(e) => {
                            error_text = format!("response read error: {e}");
                            state = "failed";
                            stage = "upstream_read";
                        }
                    }
                }
            } else if !error_text.is_empty() {
                state = "failed";
                stage = "upstream_write";
            }

            let dur_ms = t0.elapsed().as_millis() as i64;
            let done_us = run_start.elapsed().as_micros() as u64;
            let eid = persist_group_exchange(
                &store_c,
                &events_c,
                &pid_c,
                &step,
                req_raw,
                resp_bytes,
                "HTTP/1.1",
                dur_ms,
                &attr_c,
                vec!["replay_group.last_byte_sync".into()],
                error_text.clone(),
                state,
                stage,
            );
            ReplayGroupStepResult {
                step_index: idx,
                step_id: step.id,
                step_name: step.name,
                skipped: false,
                exchange_id: Some(eid),
                status_code,
                connection_id: conn_id,
                gate_released_at_us: gate_us,
                completed_at_us: done_us,
                duration_ms: dur_ms,
                extracted_vars: HashMap::new(),
                error_text,
            }
        }));
    }

    let mut results = Vec::with_capacity(n);
    for h in handles {
        if let Ok(r) = h.await {
            results.push(r);
        }
    }
    results.sort_by_key(|r| r.step_index);
    let min_gate = results.iter().map(|r| r.gate_released_at_us).min().unwrap_or(0);
    let max_gate = results.iter().map(|r| r.gate_released_at_us).max().unwrap_or(0);

    Ok(ReplayGroupRunResult {
        collection_id: collection.id.clone(),
        collection_name: collection.name.clone(),
        execution_mode: collection.execution_mode,
        total_steps: collection.steps.len(),
        executed_steps: results.len(),
        sync_spread_us: Some(max_gate.saturating_sub(min_gate)),
        final_vars: HashMap::new(),
        results,
    })
}

/// True HTTP/2 Single-Connection Multiplexed Synchronized Burst: opens ONE HTTP/2 connection,
/// prepares all N streams on that connection, synchronizes at a barrier, and releases all N
/// streams/final-data frames together on the same wire connection!
async fn run_parallel_h2_single_packet(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    project_id: &str,
    collection: &ReplayCollection,
    attribution: ActorAttribution,
) -> Result<ReplayGroupRunResult, String> {
    let first = &collection.steps[0];
    let routing = load_project_routing_config(store.as_ref(), project_id);
    let ep = TargetEndpoint {
        host: first.target_host.clone(),
        port: first.target_port,
        use_tls: first.use_tls,
        connect_ip_override: first.connect_ip.clone(),
        sni_override: first.sni_override.clone(),
        alpn_protocols: if first.use_tls {
            vec![b"h2".to_vec()]
        } else {
            Vec::new()
        },
    };
    let connected = connect_target(&ep, &routing, None)
        .await
        .map_err(|e| format!("h2 single-packet connect failed: {e}"))?;
    if first.use_tls && connected.negotiated_alpn.as_deref() != Some("h2") {
        return Err(format!(
            "target {}:{} did not negotiate HTTP/2 ALPN (got {:?}); use parallel_last_byte_sync for HTTP/1.1",
            first.target_host, first.target_port, connected.negotiated_alpn
        ));
    }

    let (send_req, h2_conn) = h2::client::handshake(connected.stream)
        .await
        .map_err(|e| format!("h2 handshake failed: {e}"))?;
    let conn_task = tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let n = collection.steps.len();
    let barrier = Arc::new(Barrier::new(n));
    let run_start = Instant::now();
    let conn_id = format!("h2-single-conn-{}", &new_id()[..8]);
    let mut handles = Vec::with_capacity(n);

    for (idx, step) in collection.steps.iter().cloned().enumerate() {
        let store_c = Arc::clone(&store);
        let events_c = events.clone();
        let pid_c = project_id.to_string();
        let attr_c = attribution.clone();
        let bar_c = Arc::clone(&barrier);
        let sr = send_req.clone();
        let cid = conn_id.clone();

        handles.push(tokio::spawn(async move {
            let mut req_raw = decode_step_bytes(&step).unwrap_or_default();
            if step.auto_content_length {
                req_raw = recalculate_content_length_with_trace(&req_raw).0;
            }
            let scheme = if step.use_tls { "https" } else { "http" };
            let default_auth = format!("{}:{}", step.target_host, step.target_port);
            let built: Result<(http::Request<()>, Vec<u8>), String> =
                http1_raw_to_h2_spec(&req_raw, scheme, &default_auth).and_then(|(spec, _)| {
                    let uri = format!("{}://{}{}", spec.scheme, spec.authority, spec.path);
                    let mut b = http::Request::builder()
                        .method(spec.method.as_str())
                        .uri(uri)
                        .version(http::Version::HTTP_2);
                    for h in &spec.headers {
                        b = b.header(h.name.as_str(), h.value.as_str());
                    }
                    b.body(())
                        .map(|r| (r, spec.body))
                        .map_err(|e| e.to_string())
                });

            let Ok((h2_req, body)) = built else {
                bar_c.wait().await;
                let gate_us = run_start.elapsed().as_micros() as u64;
                let err = "failed to build HTTP/2 request from raw bytes".to_string();
                return ReplayGroupStepResult {
                    step_index: idx,
                    step_id: step.id,
                    step_name: step.name,
                    skipped: false,
                    exchange_id: None,
                    status_code: None,
                    connection_id: cid,
                    gate_released_at_us: gate_us,
                    completed_at_us: run_start.elapsed().as_micros() as u64,
                    duration_ms: 0,
                    extracted_vars: HashMap::new(),
                    error_text: err,
                };
            };

            let ready_sr = sr.ready().await;
            let (resp_fut_opt, gate_us, send_err) = match ready_sr {
                Ok(mut ready) => {
                    if body.len() > 1 {
                        // Send HEADERS + body prefix before barrier, then barrier-release final byte!
                        match ready.send_request(h2_req, false) {
                            Ok((resp_fut, mut send_stream)) => {
                                let _ = send_stream
                                    .send_data(Bytes::copy_from_slice(&body[..body.len() - 1]), false);
                                bar_c.wait().await;
                                let g = run_start.elapsed().as_micros() as u64;
                                let _ = send_stream
                                    .send_data(Bytes::copy_from_slice(&body[body.len() - 1..]), true);
                                (Some(resp_fut), g, None)
                            }
                            Err(e) => {
                                bar_c.wait().await;
                                (None, run_start.elapsed().as_micros() as u64, Some(e.to_string()))
                            }
                        }
                    } else {
                        bar_c.wait().await;
                        let g = run_start.elapsed().as_micros() as u64;
                        let end_stream = body.is_empty();
                        match ready.send_request(h2_req, end_stream) {
                            Ok((resp_fut, mut send_stream)) => {
                                if !body.is_empty() {
                                    let _ = send_stream.send_data(Bytes::from(body), true);
                                }
                                (Some(resp_fut), g, None)
                            }
                            Err(e) => (None, g, Some(e.to_string())),
                        }
                    }
                }
                Err(e) => {
                    bar_c.wait().await;
                    (None, run_start.elapsed().as_micros() as u64, Some(e.to_string()))
                }
            };

            let t0 = Instant::now();
            let mut resp_bytes = Vec::new();
            let mut status_code = None;
            let mut error_text = send_err.unwrap_or_default();
            let mut state = "completed";
            let mut stage = "";

            if let Some(resp_fut) = resp_fut_opt {
                match resp_fut.await {
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        status_code = Some(status);
                        let resp_headers = resp.headers().clone();
                        let mut recv = resp.into_body();
                        let mut body_acc = Vec::new();
                        while let Some(chunk_res) = recv.data().await {
                            match chunk_res {
                                Ok(chunk) => {
                                    let _ = recv.flow_control().release_capacity(chunk.len());
                                    body_acc.extend_from_slice(&chunk);
                                }
                                Err(e) => {
                                    error_text = format!("h2 stream data error: {e}");
                                    state = "incomplete";
                                    stage = "h2_reset";
                                    break;
                                }
                            }
                        }
                        let trailers = recv.trailers().await.ok().flatten();
                        let hdr_vec: Vec<RawHeader> = resp_headers
                            .iter()
                            .map(|(k, v)| RawHeader {
                                name: k.as_str().to_string(),
                                value: String::from_utf8_lossy(v.as_bytes()).to_string(),
                            })
                            .collect();
                        let trl_vec: Vec<RawHeader> = trailers
                            .as_ref()
                            .map(|hm| {
                                hm.iter()
                                    .map(|(k, v)| RawHeader {
                                        name: k.as_str().to_string(),
                                        value: String::from_utf8_lossy(v.as_bytes()).to_string(),
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        resp_bytes = format_h2_response_reconstructed(
                            status,
                            &hdr_vec,
                            &body_acc,
                            &trl_vec,
                        );
                    }
                    Err(e) => {
                        error_text = format!("h2 response error: {e}");
                        state = "failed";
                        stage = "h2_response";
                    }
                }
            } else {
                state = "failed";
                stage = "h2_send";
            }

            let dur_ms = t0.elapsed().as_millis() as i64;
            let done_us = run_start.elapsed().as_micros() as u64;
            let eid = persist_group_exchange(
                &store_c,
                &events_c,
                &pid_c,
                &step,
                req_raw,
                resp_bytes,
                "HTTP/2",
                dur_ms,
                &attr_c,
                vec![
                    "replay_group.h2_single_packet".into(),
                    "protocol.h2_reconstructed_view".into(),
                ],
                error_text.clone(),
                state,
                stage,
            );
            ReplayGroupStepResult {
                step_index: idx,
                step_id: step.id,
                step_name: step.name,
                skipped: false,
                exchange_id: Some(eid),
                status_code,
                connection_id: cid,
                gate_released_at_us: gate_us,
                completed_at_us: done_us,
                duration_ms: dur_ms,
                extracted_vars: HashMap::new(),
                error_text,
            }
        }));
    }

    let mut results = Vec::with_capacity(n);
    for h in handles {
        if let Ok(r) = h.await {
            results.push(r);
        }
    }
    conn_task.abort();
    results.sort_by_key(|r| r.step_index);
    let min_gate = results.iter().map(|r| r.gate_released_at_us).min().unwrap_or(0);
    let max_gate = results.iter().map(|r| r.gate_released_at_us).max().unwrap_or(0);

    Ok(ReplayGroupRunResult {
        collection_id: collection.id.clone(),
        collection_name: collection.name.clone(),
        execution_mode: collection.execution_mode,
        total_steps: collection.steps.len(),
        executed_steps: results.len(),
        sync_spread_us: Some(max_gate.saturating_sub(min_gate)),
        final_vars: HashMap::new(),
        results,
    })
}
