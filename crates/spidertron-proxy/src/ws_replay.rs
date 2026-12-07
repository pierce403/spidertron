use crate::events::NodeEvent;
use crate::sessions::load_session_workspace;
use crate::transport::{connect_target, load_project_routing_config, TargetEndpoint};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, TrafficSource};
use spidertron_core::http::{
    find_header_end, header_value, parse_raw_request, parse_raw_response,
};
use spidertron_core::scope::is_in_scope;
use spidertron_core::sessions::{
    apply_cookie_jar_to_request, expand_template_bytes, upsert_raw_header, EnvVar,
};
use spidertron_core::ws::{
    reassemble_ws_messages, ReassembledWsMessage, WsDirection, WsError, WsFrame, WsFrameInput,
    DEFAULT_MAX_WS_DECOMPRESSED_BYTES, DEFAULT_MAX_WS_MESSAGE_BYTES,
};
use spidertron_store::{NewExchange, ProjectStore, WsFrameRecord};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::broadcast;

const META_WS_CONVERSATIONS_PREFIX: &str = "ws_conversations:";
const MAX_WS_REPLAY_READ_FRAMES: usize = 256;
const MAX_WS_REPLAY_BUF_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsConversationStep {
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_text_opcode")]
    pub opcode: u8,
    #[serde(default = "default_true")]
    pub fin: bool,
    #[serde(default)]
    pub payload_text: Option<String>,
    #[serde(default)]
    pub payload_base64: Option<String>,
    #[serde(default)]
    pub delay_ms: u64,
    #[serde(default = "default_expect_replies")]
    pub expect_reply_frames: usize,
}

fn default_text_opcode() -> u8 {
    0x1
}
fn default_true() -> bool {
    true
}
fn default_expect_replies() -> usize {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsConversation {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub target_host: String,
    pub target_port: u16,
    #[serde(default)]
    pub use_tls: bool,
    #[serde(default)]
    pub handshake_raw_base64: String,
    #[serde(default)]
    pub handshake_text: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub source_exchange_id: Option<String>,
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
    #[serde(default)]
    pub steps: Vec<WsConversationStep>,
    #[serde(default = "default_read_timeout_ms")]
    pub read_timeout_ms: u64,
    pub created_at_ms: i64,
}

fn default_read_timeout_ms() -> u64 {
    600
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsReplayResult {
    pub replay_mode: String,
    pub conversation_id: String,
    pub exchange_id: String,
    pub connected: bool,
    pub handshake_status: Option<u16>,
    pub error_text: String,
    pub sent_frames: usize,
    pub received_frames: usize,
    pub raw_frames: Vec<WsFrameRecord>,
    pub reassembled_messages: Vec<ReassembledWsMessage>,
    pub duration_ms: i64,
}

pub fn load_ws_conversations(store: &dyn ProjectStore, project_id: &str) -> Vec<WsConversation> {
    let key = format!("{META_WS_CONVERSATIONS_PREFIX}{project_id}");
    store
        .get_meta(&key)
        .ok()
        .flatten()
        .and_then(|json| serde_json::from_str::<Vec<WsConversation>>(&json).ok())
        .unwrap_or_default()
}

pub fn save_ws_conversations(
    store: &dyn ProjectStore,
    project_id: &str,
    items: &[WsConversation],
) -> Result<(), String> {
    let key = format!("{META_WS_CONVERSATIONS_PREFIX}{project_id}");
    let json = serde_json::to_string(items).map_err(|e| e.to_string())?;
    store.set_meta(&key, &json).map_err(|e| e.to_string())
}

fn resolve_handshake_bytes(conv: &WsConversation) -> Result<Vec<u8>, String> {
    if !conv.handshake_raw_base64.is_empty() {
        STANDARD
            .decode(&conv.handshake_raw_base64)
            .map_err(|e| format!("invalid handshake_raw_base64: {e}"))
    } else if !conv.handshake_text.is_empty() {
        Ok(conv.handshake_text.as_bytes().to_vec())
    } else {
        Ok(format!(
            "GET / HTTP/1.1\r\nHost: {}:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n",
            conv.target_host, conv.target_port
        )
        .into_bytes())
    }
}

fn resolve_step_payload(
    step: &WsConversationStep,
    vars: &BTreeMap<String, EnvVar>,
) -> Result<Vec<u8>, String> {
    if let Some(ref b64) = step.payload_base64 {
        if !b64.is_empty() {
            return STANDARD
                .decode(b64)
                .map_err(|e| format!("step '{}' invalid payload_base64: {e}", step.label));
        }
    }
    let raw = step.payload_text.as_deref().unwrap_or("").as_bytes();
    Ok(expand_template_bytes(raw, vars).0)
}

/// Independently reconnect and replay a saved authenticated WebSocket conversation,
/// logging the HTTP Upgrade exchange and every sent/received RFC 6455 frame distinctly
/// from live tunnel injection (`tags: ["ws-replay"]`).
pub async fn replay_ws_conversation(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    conv: &WsConversation,
    attribution: ActorAttribution,
) -> Result<WsReplayResult, String> {
    let started = Instant::now();
    let mut vars: BTreeMap<String, EnvVar> = conv
        .variables
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                EnvVar {
                    key: k.clone(),
                    value: v.clone(),
                    is_secret: false,
                },
            )
        })
        .collect();

    let mut handshake = resolve_handshake_bytes(conv)?;
    if !vars.is_empty() {
        handshake = expand_template_bytes(&handshake, &vars).0;
    }

    // Apply optional PAR-08 session profile (vars + isolated cookie jar) to the Upgrade handshake
    if let Some(ref sid) = conv.session_id {
        let ws = load_session_workspace(store.as_ref(), &conv.project_id);
        if let Some(sess) = ws.sessions.iter().find(|s| s.id == *sid) {
            let sess_vars = ws.resolve_vars(sess);
            for (k, v) in sess_vars {
                vars.entry(k).or_insert(v);
            }
            handshake = expand_template_bytes(&handshake, &vars).0;
            let parsed_path = parse_raw_request(&handshake)
                .map(|p| p.path)
                .unwrap_or_else(|_| "/".into());
            let (with_cookies, _) = apply_cookie_jar_to_request(
                &handshake,
                &sess.cookie_jar,
                &conv.target_host,
                &parsed_path,
                conv.use_tls,
                now_ms(),
                &[],
            );
            handshake = with_cookies;
        }
    }

    // Ensure Sec-WebSocket-Key exists for RFC 6455 handshake validity
    let has_ws_key = parse_raw_request(&handshake)
        .ok()
        .and_then(|p| header_value(&p.headers, "sec-websocket-key").map(|_| ()))
        .is_some();
    if !has_ws_key {
        let key_seed = new_id();
        let ws_key = STANDARD.encode(&key_seed.as_bytes()[..16]);
        handshake = upsert_raw_header(&handshake, "Sec-WebSocket-Key", &ws_key, &[]).0;
    }

    let parsed_req = parse_raw_request(&handshake).ok();
    let method = parsed_req
        .as_ref()
        .map(|p| p.method.clone())
        .unwrap_or_else(|| "GET".into());
    let path = parsed_req
        .as_ref()
        .map(|p| p.path.clone())
        .unwrap_or_else(|| "/".into());
    let query = parsed_req
        .as_ref()
        .map(|p| p.query.clone())
        .unwrap_or_default();
    let http_version = parsed_req
        .as_ref()
        .map(|p| p.version.clone())
        .unwrap_or_else(|| "HTTP/1.1".into());
    let req_headers = parsed_req
        .as_ref()
        .map(|p| p.headers.clone())
        .unwrap_or_default();

    let scheme = if conv.use_tls { "https" } else { "http" };
    if let Some(reason) = crate::agent_scope::agent_scope_violation(
        store.as_ref(), &conv.project_id, &attribution, scheme, &conv.target_host, conv.target_port, &path,
    ) {
        return Err(reason);
    }
    let scope_rules = store.list_scope_rules(&conv.project_id).unwrap_or_default();
    let in_scope = is_in_scope(
        &scope_rules,
        scheme,
        &conv.target_host,
        conv.target_port,
        &path,
        true,
    );

    let routing = load_project_routing_config(store.as_ref(), &conv.project_id);
    let ep = TargetEndpoint {
        host: conv.target_host.clone(),
        port: conv.target_port,
        use_tls: conv.use_tls,
        connect_ip_override: None,
        sni_override: None,
        alpn_protocols: vec![b"http/1.1".to_vec()],
    };

    let exchange_id = new_id();
    let mut stream = match connect_target(&ep, &routing, None).await {
        Ok(conn) => conn.stream,
        Err(e) => {
            let err_str = format!("ws reconnect failed: {e}");
            let saved = store
                .insert_exchange(&NewExchange {
                    id: exchange_id.clone(),
                    project_id: conv.project_id.clone(),
                    scheme: scheme.into(),
                    host: conv.target_host.clone(),
                    port: conv.target_port,
                    method,
                    path,
                    query,
                    http_version,
                    status_code: None,
                    content_type: String::new(),
                    duration_ms: started.elapsed().as_millis() as i64,
                    req_raw: handshake,
                    resp_raw: Vec::new(),
                    req_original_raw: Vec::new(),
                    resp_original_raw: Vec::new(),
                    interim_responses_raw: Vec::new(),
                    req_headers,
                    resp_headers: Vec::new(),
                    source: TrafficSource::Replay,
                    attribution,
                    parent_exchange_id: conv.source_exchange_id.clone(),
                    in_scope,
                    intercepted: false,
                    modified: false,
                    is_websocket: true,
                    tags: vec!["ws-replay".into()],
                    notes: format!("ws conversation replay '{}' failed to connect", conv.name),
                    error_text: err_str.clone(),
                    attempt_state: "failed".into(),
                    failure_stage: "connect".into(),
                    transforms: Vec::new(),
                    truncated: false,
                    created_at_ms: now_ms(),
                })
                .map_err(|se| se.to_string())?;
            let _ = events.send(NodeEvent::ExchangeRecorded(saved));
            return Ok(WsReplayResult {
                replay_mode: "independent_reconnect".into(),
                conversation_id: conv.id.clone(),
                exchange_id,
                connected: false,
                handshake_status: None,
                error_text: err_str,
                sent_frames: 0,
                received_frames: 0,
                raw_frames: Vec::new(),
                reassembled_messages: Vec::new(),
                duration_ms: started.elapsed().as_millis() as i64,
            });
        }
    };

    if let Err(e) = stream.write_all(&handshake).await {
        return Err(format!("failed to write ws handshake: {e}"));
    }

    // Read HTTP Upgrade response headers cleanly without dropping any trailing WebSocket frame bytes
    let mut read_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_split = loop {
        if let Some((_, body_off, _)) = find_header_end(&read_buf) {
            break Ok(body_off);
        }
        if read_buf.len() >= 65536 {
            break Err("ws handshake response headers exceeded 64 KiB".to_string());
        }
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await {
            Ok(Ok(0)) => break Err("server closed connection before completing ws handshake".into()),
            Ok(Ok(n)) => read_buf.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) => break Err(format!("read error during ws handshake: {e}")),
            Err(_) => break Err("timed out waiting for ws handshake response".into()),
        }
    };

    let (resp_raw, mut ws_read_buf, mut error_text) = match header_split {
        Ok(off) => {
            let leftover = read_buf.split_off(off);
            (read_buf, leftover, String::new())
        }
        Err(e) => (read_buf, Vec::new(), e),
    };

    let parsed_resp = parse_raw_response(&resp_raw).ok();
    let handshake_status = parsed_resp.as_ref().map(|p| p.status_code);
    let resp_headers = parsed_resp
        .as_ref()
        .map(|p| p.headers.clone())
        .unwrap_or_default();
    let connected = error_text.is_empty() && handshake_status == Some(101);
    if error_text.is_empty() && !connected {
        error_text = format!(
            "websocket handshake rejected with HTTP status {}",
            handshake_status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "none".into())
        );
    }

    let saved_ex = store
        .insert_exchange(&NewExchange {
            id: exchange_id.clone(),
            project_id: conv.project_id.clone(),
            scheme: scheme.into(),
            host: conv.target_host.clone(),
            port: conv.target_port,
            method,
            path,
            query,
            http_version,
            status_code: handshake_status,
            content_type: header_value(&resp_headers, "content-type")
                .unwrap_or("")
                .to_string(),
            duration_ms: started.elapsed().as_millis() as i64,
            req_raw: handshake,
            resp_raw,
            req_original_raw: Vec::new(),
            resp_original_raw: Vec::new(),
            interim_responses_raw: Vec::new(),
            req_headers,
            resp_headers,
            source: TrafficSource::Replay,
            attribution: attribution.clone(),
            parent_exchange_id: conv.source_exchange_id.clone(),
            in_scope,
            intercepted: false,
            modified: false,
            is_websocket: true,
            tags: vec!["ws-replay".into()],
            notes: format!("independent ws conversation replay '{}'", conv.name),
            error_text: error_text.clone(),
            attempt_state: if connected { "completed" } else { "failed" }.into(),
            failure_stage: if connected { "" } else { "ws_handshake" }.into(),
            transforms: Vec::new(),
            truncated: false,
            created_at_ms: now_ms(),
        })
        .map_err(|e| e.to_string())?;
    let _ = events.send(NodeEvent::ExchangeRecorded(saved_ex));

    if !connected {
        return Ok(WsReplayResult {
            replay_mode: "independent_reconnect".into(),
            conversation_id: conv.id.clone(),
            exchange_id,
            connected: false,
            handshake_status,
            error_text,
            sent_frames: 0,
            received_frames: 0,
            raw_frames: Vec::new(),
            reassembled_messages: Vec::new(),
            duration_ms: started.elapsed().as_millis() as i64,
        });
    }

    let mut frame_index = 0i64;
    let mut sent_frames = 0usize;
    let mut received_frames = 0usize;
    let mut recorded = Vec::new();
    let mut frame_inputs = Vec::new();
    let read_timeout = Duration::from_millis(conv.read_timeout_ms.clamp(100, 10_000));

    for (step_idx, step) in conv.steps.iter().enumerate() {
        if step.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(step.delay_ms.min(10_000))).await;
        }
        let payload = resolve_step_payload(step, &vars)?;
        let mask_seed = new_id();
        let b = mask_seed.as_bytes();
        let frame = WsFrame {
            fin: step.fin,
            rsv: 0,
            opcode: step.opcode,
            masked: true,
            masking_key: Some([b[0], b[1], b[2], b[3]]),
            payload: payload.clone(),
        };
        let wire = frame.encode();
        if let Err(e) = stream.write_all(&wire).await {
            error_text = format!("write failed at step #{step_idx}: {e}");
            break;
        }
        let rec = WsFrameRecord {
            id: new_id(),
            project_id: conv.project_id.clone(),
            exchange_id: exchange_id.clone(),
            frame_index,
            direction: WsDirection::ClientToServer,
            opcode: frame.opcode,
            fin: frame.fin,
            payload_base64: STANDARD.encode(&payload),
            payload_text: String::from_utf8_lossy(&payload).to_string(),
            payload_raw: payload.clone(),
            modified: false,
            dropped: false,
            actor_name: attribution.actor_name.clone(),
            actor_kind: attribution.actor_kind.clone(),
            task_id: attribution.task_id.clone(),
            created_at_ms: now_ms(),
        };
        if let Ok(saved) = store.insert_ws_frame(&rec) {
            let _ = events.send(NodeEvent::WsFrameRecorded(saved.clone()));
            recorded.push(saved);
        }
        frame_inputs.push(WsFrameInput {
            frame_index,
            direction: WsDirection::ClientToServer,
            opcode: frame.opcode,
            fin: frame.fin,
            rsv: frame.rsv,
            masked: true,
            payload,
        });
        frame_index += 1;
        sent_frames += 1;

        // Read expected server reply frames with bounded timeout & frame count
        let mut got_this_step = 0usize;
        while got_this_step < step.expect_reply_frames && received_frames < MAX_WS_REPLAY_READ_FRAMES
        {
            match WsFrame::decode(&ws_read_buf) {
                Ok((srv_frame, consumed)) => {
                    ws_read_buf.drain(..consumed);
                    let rec = WsFrameRecord {
                        id: new_id(),
                        project_id: conv.project_id.clone(),
                        exchange_id: exchange_id.clone(),
                        frame_index,
                        direction: WsDirection::ServerToClient,
                        opcode: srv_frame.opcode,
                        fin: srv_frame.fin,
                        payload_base64: STANDARD.encode(&srv_frame.payload),
                        payload_text: String::from_utf8_lossy(&srv_frame.payload).to_string(),
                        payload_raw: srv_frame.payload.clone(),
                        modified: false,
                        dropped: false,
                        actor_name: attribution.actor_name.clone(),
                        actor_kind: attribution.actor_kind.clone(),
                        task_id: attribution.task_id.clone(),
                        created_at_ms: now_ms(),
                    };
                    if let Ok(saved) = store.insert_ws_frame(&rec) {
                        let _ = events.send(NodeEvent::WsFrameRecorded(saved.clone()));
                        recorded.push(saved);
                    }
                    frame_inputs.push(WsFrameInput {
                        frame_index,
                        direction: WsDirection::ServerToClient,
                        opcode: srv_frame.opcode,
                        fin: srv_frame.fin,
                        rsv: srv_frame.rsv,
                        masked: srv_frame.masked,
                        payload: srv_frame.payload,
                    });
                    frame_index += 1;
                    received_frames += 1;
                    got_this_step += 1;
                    if srv_frame.opcode == 0x8 {
                        break;
                    }
                }
                Err(WsError::Incomplete) => {
                    if ws_read_buf.len() >= MAX_WS_REPLAY_BUF_BYTES {
                        error_text = "server ws frame exceeded bounded replay buffer".into();
                        break;
                    }
                    match tokio::time::timeout(read_timeout, stream.read(&mut tmp)).await {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => ws_read_buf.extend_from_slice(&tmp[..n]),
                        Ok(Err(e)) => {
                            error_text = format!("ws read error: {e}");
                            break;
                        }
                        Err(_) => break,
                    }
                }
                Err(WsError::Invalid(e)) => {
                    error_text = format!("invalid server ws frame: {e}");
                    break;
                }
            }
        }
    }

    let reassembled_messages = reassemble_ws_messages(
        &frame_inputs,
        DEFAULT_MAX_WS_MESSAGE_BYTES,
        DEFAULT_MAX_WS_DECOMPRESSED_BYTES,
    );

    Ok(WsReplayResult {
        replay_mode: "independent_reconnect".into(),
        conversation_id: conv.id.clone(),
        exchange_id,
        connected: true,
        handshake_status,
        error_text,
        sent_frames,
        received_frames,
        raw_frames: recorded,
        reassembled_messages,
        duration_ms: started.elapsed().as_millis() as i64,
    })
}
