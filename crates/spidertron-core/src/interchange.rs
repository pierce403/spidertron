use crate::http::{find_header_end, parse_raw_request, parse_raw_response, RawHeader};
use crate::reporting::{redact_text, sha256_hex, RedactionPolicy};
use crate::rewrite::RewriteRule;
use crate::scope::ScopeRule;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const ARCHIVE_SCHEMA_VERSION: &str = "1";
pub const DEFAULT_MAX_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterchangeLossReport {
    pub format: String,
    pub lossless_raw_bytes: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveExchangeItem {
    pub id: String,
    pub sequence_num: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub query: String,
    pub http_version: String,
    pub status_code: Option<u16>,
    pub content_type: String,
    pub duration_ms: i64,
    pub req_raw_base64: String,
    pub resp_raw_base64: String,
    #[serde(default)]
    pub req_original_raw_base64: String,
    #[serde(default)]
    pub resp_original_raw_base64: String,
    #[serde(default)]
    pub interim_responses_base64: Vec<String>,
    pub source: String,
    pub actor_name: String,
    pub actor_kind: String,
    /// How the actor was established. Archives written before it was kept omit it, and the
    /// exchange imports as `unknown`.
    #[serde(default)]
    pub attribution_basis: String,
    pub task_id: Option<String>,
    pub parent_exchange_id: Option<String>,
    pub in_scope: bool,
    pub intercepted: bool,
    pub modified: bool,
    pub is_websocket: bool,
    pub tags: Vec<String>,
    pub notes: String,
    pub error_text: String,
    pub attempt_state: String,
    pub failure_stage: String,
    pub transforms: Vec<String>,
    pub truncated: bool,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveWsFrameItem {
    pub id: String,
    pub exchange_id: String,
    pub frame_index: i64,
    pub direction: String,
    pub opcode: u8,
    pub fin: bool,
    pub payload_base64: String,
    pub modified: bool,
    pub dropped: bool,
    pub actor_name: String,
    pub actor_kind: String,
    pub task_id: Option<String>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveFindingItem {
    pub id: String,
    pub exchange_id: Option<String>,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub category: String,
    pub confidence: String,
    pub description: String,
    pub evidence: String,
    pub remediation: String,
    pub status: String,
    pub actor_name: String,
    pub actor_kind: String,
    pub task_id: Option<String>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveTaskItem {
    pub id: String,
    pub title: String,
    pub description: String,
    pub status: String,
    pub assignee: String,
    pub external_ref: String,
    pub created_by: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveReplaySessionItem {
    pub id: String,
    pub name: String,
    pub target_host: String,
    pub target_port: u16,
    pub use_tls: bool,
    pub raw_request_base64: String,
    pub auto_content_length: bool,
    pub source_exchange_id: Option<String>,
    pub actor_name: String,
    pub actor_kind: String,
    pub task_id: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivePendingJobDisposition {
    pub job_id: String,
    pub job_kind: String,
    pub original_status: String,
    pub restored_disposition: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivePayload {
    pub project_id: String,
    pub project_name: String,
    pub project_description: String,
    pub created_by: String,
    pub exported_at_ms: i64,
    pub redacted: bool,
    pub redactions_applied: usize,
    #[serde(default)]
    pub tasks: Vec<ArchiveTaskItem>,
    #[serde(default)]
    pub scope_rules: Vec<ScopeRule>,
    #[serde(default)]
    pub rewrite_rules: Vec<RewriteRule>,
    #[serde(default)]
    pub exchanges: Vec<ArchiveExchangeItem>,
    #[serde(default)]
    pub ws_frames: Vec<ArchiveWsFrameItem>,
    #[serde(default)]
    pub findings: Vec<ArchiveFindingItem>,
    #[serde(default)]
    pub replay_sessions: Vec<ArchiveReplaySessionItem>,
    #[serde(default)]
    pub pending_job_dispositions: Vec<ArchivePendingJobDisposition>,
    /// Project-scoped config snapshots (saved queries, capture policy, routing, pools, replay groups, finding collections).
    /// Secret session workspaces are omitted automatically when `redacted = true`.
    #[serde(default)]
    pub metadata_configs: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpidertronArchive {
    pub archive_schema_version: String,
    pub generator: String,
    pub generator_version: String,
    /// SHA-256 hex digest of canonical serialized `payload`. Integrity check only — NOT an author signature.
    pub content_sha256: String,
    pub signature_status: String,
    pub payload: ArchivePayload,
}

impl SpidertronArchive {
    pub fn seal(payload: ArchivePayload) -> Result<Self, String> {
        let canonical = serde_json::to_vec(&payload).map_err(|e| format!("serialize payload: {e}"))?;
        let digest = sha256_hex(&canonical);
        Ok(Self {
            archive_schema_version: ARCHIVE_SCHEMA_VERSION.to_string(),
            generator: "Spidertron".to_string(),
            generator_version: crate::build_info::VERSION.to_string(),
            content_sha256: digest,
            signature_status: "unsigned_content_hash_only".to_string(),
            payload,
        })
    }

    pub fn verify_integrity(&self) -> Result<(), String> {
        if self.archive_schema_version != ARCHIVE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported archive_schema_version '{}' (supported: '{}')",
                self.archive_schema_version, ARCHIVE_SCHEMA_VERSION
            ));
        }
        let canonical =
            serde_json::to_vec(&self.payload).map_err(|e| format!("serialize payload: {e}"))?;
        let computed = sha256_hex(&canonical);
        if computed != self.content_sha256 {
            return Err(format!(
                "archive integrity check failed: content_sha256 mismatch (expected {}, computed {})",
                self.content_sha256, computed
            ));
        }
        // Validate every base64 payload upfront so partial imports never occur
        for ex in &self.payload.exchanges {
            STANDARD
                .decode(&ex.req_raw_base64)
                .map_err(|e| format!("exchange {} invalid req_raw_base64: {e}", ex.id))?;
            STANDARD
                .decode(&ex.resp_raw_base64)
                .map_err(|e| format!("exchange {} invalid resp_raw_base64: {e}", ex.id))?;
            if !ex.req_original_raw_base64.is_empty() {
                STANDARD
                    .decode(&ex.req_original_raw_base64)
                    .map_err(|e| format!("exchange {} invalid req_original_raw_base64: {e}", ex.id))?;
            }
            if !ex.resp_original_raw_base64.is_empty() {
                STANDARD
                    .decode(&ex.resp_original_raw_base64)
                    .map_err(|e| format!("exchange {} invalid resp_original_raw_base64: {e}", ex.id))?;
            }
            for (i, b) in ex.interim_responses_base64.iter().enumerate() {
                STANDARD
                    .decode(b)
                    .map_err(|e| format!("exchange {} interim[{i}] invalid base64: {e}", ex.id))?;
            }
        }
        for f in &self.payload.ws_frames {
            STANDARD
                .decode(&f.payload_base64)
                .map_err(|e| format!("ws_frame {} invalid payload_base64: {e}", f.id))?;
        }
        for rs in &self.payload.replay_sessions {
            STANDARD
                .decode(&rs.raw_request_base64)
                .map_err(|e| format!("replay_session {} invalid raw_request_base64: {e}", rs.id))?;
        }
        Ok(())
    }

    pub fn parse_and_verify(raw_json: &str, max_bytes: usize) -> Result<Self, String> {
        if raw_json.len() > max_bytes {
            return Err(format!(
                "archive size {} bytes exceeds maximum allowed {} bytes",
                raw_json.len(),
                max_bytes
            ));
        }
        let archive: Self = serde_json::from_str(raw_json)
            .map_err(|e| format!("corrupt archive JSON: {e}"))?;
        archive.verify_integrity()?;
        Ok(archive)
    }
}

/// Redact sensitive header values and tokens inside raw HTTP bytes for archive export (never mutates stored originals).
pub fn redact_raw_http_bytes(raw: &[u8], policy: &RedactionPolicy) -> (Vec<u8>, usize) {
    if raw.is_empty() {
        return (Vec::new(), 0);
    }
    let Some((hdr_end, body_off, _)) = find_header_end(raw) else {
        let s = String::from_utf8_lossy(raw);
        let (red, c) = redact_text(&s, policy);
        return if c > 0 {
            (red.into_bytes(), c)
        } else {
            (raw.to_vec(), 0)
        };
    };
    let head_str = String::from_utf8_lossy(&raw[..hdr_end]);
    let (red_head, c1) = redact_text(&head_str, policy);
    let body = &raw[body_off..];
    // Preserve untouched binary body bytes unless text/JWT redaction hits
    let (red_body, c2) = match std::str::from_utf8(body) {
        Ok(body_str) => {
            let (rb, c) = redact_text(body_str, policy);
            if c > 0 {
                (rb.into_bytes(), c)
            } else {
                (body.to_vec(), 0)
            }
        }
        Err(_) => (body.to_vec(), 0),
    };
    if c1 == 0 && c2 == 0 {
        return (raw.to_vec(), 0);
    }
    let sep = &raw[hdr_end..body_off];
    let mut out = Vec::with_capacity(red_head.len() + sep.len() + red_body.len());
    out.extend_from_slice(red_head.as_bytes());
    out.extend_from_slice(sep);
    out.extend_from_slice(&red_body);
    (out, c1 + c2)
}

// =========================================================================
// HAR 1.2 Export & Import
// =========================================================================

#[derive(Debug, Clone)]
pub struct InterchangeExchange {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub query: String,
    pub http_version: String,
    pub status_code: Option<u16>,
    pub content_type: String,
    pub duration_ms: i64,
    pub created_at_ms: i64,
    pub req_raw: Vec<u8>,
    pub resp_raw: Vec<u8>,
    pub notes: String,
}

pub fn har_loss_report() -> InterchangeLossReport {
    InterchangeLossReport {
        format: "HAR 1.2".into(),
        lossless_raw_bytes: false,
        notes: vec![
            "HAR 1.2 models normalized HTTP messages rather than exact wire bytes: chunked framing, raw header whitespace, interim 1xx responses, and non-UTF8 header bytes are not preserved.".into(),
            "WebSocket transcripts, scope/rewrite rules, Replay groups, and finding triage metadata are outside the HAR 1.2 core schema.".into(),
        ],
    }
}

pub fn export_har_1_2(exchanges: &[InterchangeExchange]) -> (String, InterchangeLossReport) {
    let mut entries = Vec::with_capacity(exchanges.len());
    for ex in exchanges {
        let default_port = if ex.scheme.eq_ignore_ascii_case("https") { 443 } else { 80 };
        let host_part = if ex.port == default_port {
            ex.host.clone()
        } else {
            format!("{}:{}", ex.host, ex.port)
        };
        let url = if ex.query.is_empty() {
            format!("{}://{}{}", ex.scheme, host_part, ex.path)
        } else {
            format!("{}://{}{}?{}", ex.scheme, host_part, ex.path, ex.query)
        };

        let req_parsed = parse_raw_request(&ex.req_raw).ok();
        let req_headers: Vec<serde_json::Value> = req_parsed
            .as_ref()
            .map(|p| {
                p.headers
                    .iter()
                    .map(|h| serde_json::json!({ "name": h.name, "value": h.value }))
                    .collect()
            })
            .unwrap_or_default();
        let req_body = req_parsed
            .as_ref()
            .map(|p| &ex.req_raw[p.body_offset..])
            .unwrap_or(&[]);
        let post_data = if !req_body.is_empty() {
            let mime = req_parsed
                .as_ref()
                .and_then(|p| {
                    p.headers
                        .iter()
                        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                        .map(|h| h.value.clone())
                })
                .unwrap_or_else(|| "application/octet-stream".into());
            Some(serde_json::json!({
                "mimeType": mime,
                "text": String::from_utf8_lossy(req_body),
            }))
        } else {
            None
        };

        let resp_parsed = parse_raw_response(&ex.resp_raw).ok();
        let resp_headers: Vec<serde_json::Value> = resp_parsed
            .as_ref()
            .map(|p| {
                p.headers
                    .iter()
                    .map(|h| serde_json::json!({ "name": h.name, "value": h.value }))
                    .collect()
            })
            .unwrap_or_default();
        let resp_body = resp_parsed
            .as_ref()
            .map(|p| &ex.resp_raw[p.body_offset..])
            .unwrap_or(&[]);
        let (resp_text, resp_encoding) = match std::str::from_utf8(resp_body) {
            Ok(s) => (s.to_string(), None),
            Err(_) => (STANDARD.encode(resp_body), Some("base64")),
        };

        let started_dt = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ex.created_at_ms)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_else(|| "1970-01-01T00:00:00Z".into());

        let mut req_obj = serde_json::json!({
            "method": ex.method,
            "url": url,
            "httpVersion": ex.http_version,
            "cookies": [],
            "headers": req_headers,
            "queryString": parse_query_pairs(&ex.query),
            "headersSize": req_parsed.as_ref().map(|p| p.body_offset as i64).unwrap_or(-1),
            "bodySize": req_body.len() as i64,
        });
        if let Some(pd) = post_data {
            req_obj["postData"] = pd;
        }

        let mut content_obj = serde_json::json!({
            "size": resp_body.len() as i64,
            "mimeType": ex.content_type,
            "text": resp_text,
        });
        if let Some(enc) = resp_encoding {
            content_obj["encoding"] = serde_json::json!(enc);
        }

        entries.push(serde_json::json!({
            "startedDateTime": started_dt,
            "time": ex.duration_ms.max(0),
            "request": req_obj,
            "response": {
                "status": ex.status_code.unwrap_or(0),
                "statusText": resp_parsed.as_ref().map(|p| p.reason.as_str()).unwrap_or(""),
                "httpVersion": resp_parsed.as_ref().map(|p| p.version.as_str()).unwrap_or(&ex.http_version),
                "cookies": [],
                "headers": resp_headers,
                "content": content_obj,
                "redirectURL": "",
                "headersSize": resp_parsed.as_ref().map(|p| p.body_offset as i64).unwrap_or(-1),
                "bodySize": resp_body.len() as i64,
            },
            "cache": {},
            "timings": { "send": 0, "wait": ex.duration_ms.max(0), "receive": 0 },
            "comment": ex.notes,
        }));
    }

    let doc = serde_json::json!({
        "log": {
            "version": "1.2",
            "creator": {
                "name": "Spidertron",
                "version": crate::build_info::VERSION,
            },
            "entries": entries,
        }
    });
    (
        serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into()),
        har_loss_report(),
    )
}

fn parse_query_pairs(query: &str) -> Vec<serde_json::Value> {
    if query.is_empty() {
        return Vec::new();
    }
    query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            serde_json::json!({ "name": k, "value": v })
        })
        .collect()
}

pub fn import_har_1_2(raw_json: &str) -> Result<(Vec<InterchangeExchange>, InterchangeLossReport), String> {
    if raw_json.len() > DEFAULT_MAX_ARCHIVE_BYTES {
        return Err("HAR payload exceeds maximum allowed size".into());
    }
    let v: serde_json::Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid HAR JSON: {e}"))?;
    let entries = v
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(|e| e.as_array())
        .ok_or_else(|| "HAR JSON missing required 'log.entries' array".to_string())?;

    let mut out = Vec::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        let req = entry
            .get("request")
            .ok_or_else(|| format!("HAR entry #{idx} missing 'request'"))?;
        let url_str = req
            .get("url")
            .and_then(|u| u.as_str())
            .ok_or_else(|| format!("HAR entry #{idx} missing 'request.url'"))?;
        let (scheme, host, port, path, query) = split_http_url(url_str)?;
        let method = req
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or("GET")
            .to_string();
        let http_version = req
            .get("httpVersion")
            .and_then(|h| h.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("HTTP/1.1")
            .to_string();

        let target = if query.is_empty() {
            path.clone()
        } else {
            format!("{path}?{query}")
        };
        let mut req_raw = format!("{method} {target} {http_version}\r\n").into_bytes();
        let mut has_host = false;
        if let Some(hdrs) = req.get("headers").and_then(|h| h.as_array()) {
            for h in hdrs {
                if let (Some(n), Some(val)) = (
                    h.get("name").and_then(|x| x.as_str()),
                    h.get("value").and_then(|x| x.as_str()),
                ) {
                    if n.starts_with(':') {
                        continue;
                    }
                    if n.eq_ignore_ascii_case("host") {
                        has_host = true;
                    }
                    req_raw.extend_from_slice(format!("{n}: {val}\r\n").as_bytes());
                }
            }
        }
        if !has_host {
            req_raw.extend_from_slice(format!("Host: {host}\r\n").as_bytes());
        }
        req_raw.extend_from_slice(b"\r\n");
        if let Some(text) = req
            .get("postData")
            .and_then(|p| p.get("text"))
            .and_then(|t| t.as_str())
        {
            req_raw.extend_from_slice(text.as_bytes());
        }

        let resp = entry.get("response");
        let status_code = resp
            .and_then(|r| r.get("status"))
            .and_then(|s| s.as_u64())
            .filter(|&s| s > 0 && s <= 999)
            .map(|s| s as u16);
        let status_text = resp
            .and_then(|r| r.get("statusText"))
            .and_then(|s| s.as_str())
            .unwrap_or("OK");
        let resp_ver = resp
            .and_then(|r| r.get("httpVersion"))
            .and_then(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&http_version);

        let mut resp_raw = Vec::new();
        let mut content_type = String::new();
        if let Some(sc) = status_code {
            resp_raw.extend_from_slice(format!("{resp_ver} {sc} {status_text}\r\n").as_bytes());
            if let Some(hdrs) = resp.and_then(|r| r.get("headers")).and_then(|h| h.as_array()) {
                for h in hdrs {
                    if let (Some(n), Some(val)) = (
                        h.get("name").and_then(|x| x.as_str()),
                        h.get("value").and_then(|x| x.as_str()),
                    ) {
                        if n.eq_ignore_ascii_case("content-type") && content_type.is_empty() {
                            content_type = val.to_string();
                        }
                        resp_raw.extend_from_slice(format!("{n}: {val}\r\n").as_bytes());
                    }
                }
            }
            resp_raw.extend_from_slice(b"\r\n");
            if let Some(content) = resp.and_then(|r| r.get("content")) {
                if content_type.is_empty() {
                    if let Some(m) = content.get("mimeType").and_then(|x| x.as_str()) {
                        content_type = m.to_string();
                    }
                }
                if let Some(txt) = content.get("text").and_then(|x| x.as_str()) {
                    let is_b64 = content
                        .get("encoding")
                        .and_then(|x| x.as_str())
                        .map(|e| e.eq_ignore_ascii_case("base64"))
                        .unwrap_or(false);
                    if is_b64 {
                        let decoded = STANDARD
                            .decode(txt)
                            .map_err(|e| format!("HAR entry #{idx} invalid base64 response: {e}"))?;
                        resp_raw.extend_from_slice(&decoded);
                    } else {
                        resp_raw.extend_from_slice(txt.as_bytes());
                    }
                }
            }
        }

        let created_at_ms = entry
            .get("startedDateTime")
            .and_then(|s| s.as_str())
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.timestamp_millis())
            .unwrap_or_else(crate::attribution::now_ms);
        let duration_ms = entry
            .get("time")
            .and_then(|t| t.as_f64())
            .map(|f| f.round() as i64)
            .unwrap_or(0);
        let notes = entry
            .get("comment")
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string();

        out.push(InterchangeExchange {
            scheme,
            host,
            port,
            method,
            path,
            query,
            http_version,
            status_code,
            content_type,
            duration_ms,
            created_at_ms,
            req_raw,
            resp_raw,
            notes,
        });
    }

    Ok((out, har_loss_report()))
}

// =========================================================================
// Documented Burp XML Export & Import (Lossless Base64 Request/Response, XXE-safe)
// =========================================================================

pub fn burp_xml_loss_report() -> InterchangeLossReport {
    InterchangeLossReport {
        format: "Burp XML".into(),
        lossless_raw_bytes: true,
        notes: vec![
            "Request and response wire bytes are preserved losslessly via base64=\"true\" elements.".into(),
            "Burp XML does not represent Spidertron WebSocket transcripts, interim 1xx responses, pre-rewrite original wire bytes, scope/rewrite rules, or Replay groups.".into(),
            "Proprietary binary .burp project files are NOT supported; use documented Burp XML export ('Save items') instead.".into(),
        ],
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

pub fn export_burp_xml(exchanges: &[InterchangeExchange]) -> (String, InterchangeLossReport) {
    let now_str = chrono::Utc::now().to_rfc2822();
    let mut xml = format!(
        "<?xml version=\"1.0\"?>\n<items burpVersion=\"Spidertron-{}\" exportTime=\"{}\">\n",
        xml_escape(crate::build_info::VERSION),
        xml_escape(&now_str)
    );
    for ex in exchanges {
        let default_port = if ex.scheme.eq_ignore_ascii_case("https") { 443 } else { 80 };
        let host_part = if ex.port == default_port {
            ex.host.clone()
        } else {
            format!("{}:{}", ex.host, ex.port)
        };
        let path_with_q = if ex.query.is_empty() {
            ex.path.clone()
        } else {
            format!("{}?{}", ex.path, ex.query)
        };
        let url = format!("{}://{}{}", ex.scheme, host_part, path_with_q);
        let req_b64 = STANDARD.encode(&ex.req_raw);
        let resp_b64 = STANDARD.encode(&ex.resp_raw);
        let time_str = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ex.created_at_ms)
            .map(|dt| dt.to_rfc2822())
            .unwrap_or_default();
        xml.push_str("  <item>\n");
        xml.push_str(&format!("    <time>{}</time>\n", xml_escape(&time_str)));
        xml.push_str(&format!("    <url><![CDATA[{url}]]></url>\n"));
        xml.push_str(&format!("    <host>{}</host>\n", xml_escape(&ex.host)));
        xml.push_str(&format!("    <port>{}</port>\n", ex.port));
        xml.push_str(&format!("    <protocol>{}</protocol>\n", xml_escape(&ex.scheme)));
        xml.push_str(&format!("    <method>{}</method>\n", xml_escape(&ex.method)));
        xml.push_str(&format!("    <path><![CDATA[{path_with_q}]]></path>\n"));
        xml.push_str(&format!("    <request base64=\"true\"><![CDATA[{req_b64}]]></request>\n"));
        if let Some(sc) = ex.status_code {
            xml.push_str(&format!("    <status>{sc}</status>\n"));
        } else {
            xml.push_str("    <status></status>\n");
        }
        xml.push_str(&format!("    <responselength>{}</responselength>\n", ex.resp_raw.len()));
        xml.push_str(&format!("    <mimetype>{}</mimetype>\n", xml_escape(&ex.content_type)));
        xml.push_str(&format!("    <response base64=\"true\"><![CDATA[{resp_b64}]]></response>\n"));
        xml.push_str(&format!("    <comment>{}</comment>\n", xml_escape(&ex.notes)));
        xml.push_str("  </item>\n");
    }
    xml.push_str("</items>\n");
    (xml, burp_xml_loss_report())
}

fn strip_cdata(s: &str) -> String {
    let trimmed = s.trim();
    if let Some(inner) = trimmed
        .strip_prefix("<![CDATA[")
        .and_then(|r| r.strip_suffix("]]>"))
    {
        inner.to_string()
    } else {
        xml_unescape(trimmed)
    }
}

fn extract_xml_tag(block: &str, tag: &str) -> Option<(String, String)> {
    let open_prefix = format!("<{tag}");
    let mut search_from = 0usize;
    while let Some(rel) = block[search_from..].find(&open_prefix) {
        let start = search_from + rel;
        let after_name = &block[start + open_prefix.len()..];
        let Some(first) = after_name.chars().next() else {
            return None;
        };
        if first != '>' && !first.is_whitespace() && first != '/' {
            search_from = start + open_prefix.len();
            continue;
        }
        let gt = after_name.find('>')?;
        let attrs = after_name[..gt].to_string();
        if attrs.ends_with('/') {
            return Some((attrs, String::new()));
        }
        let body_start = start + open_prefix.len() + gt + 1;
        let close_tag = format!("</{tag}>");
        let end = block[body_start..].find(&close_tag)?;
        let inner = &block[body_start..body_start + end];
        return Some((attrs, inner.to_string()));
    }
    None
}

pub fn import_burp_xml(xml: &str) -> Result<(Vec<InterchangeExchange>, InterchangeLossReport), String> {
    if xml.len() > DEFAULT_MAX_ARCHIVE_BYTES {
        return Err("Burp XML payload exceeds maximum allowed size".into());
    }
    let upper = xml.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        return Err("rejected XML containing <!DOCTYPE or <!ENTITY declaration (XXE protection)".into());
    }
    if !xml.contains("<items") {
        return Err("invalid Burp XML: missing <items> root element".into());
    }

    let mut out = Vec::new();
    let mut cursor = 0usize;
    let mut item_idx = 0usize;
    while let Some(rel_start) = xml[cursor..].find("<item>") {
        let abs_start = cursor + rel_start + "<item>".len();
        let Some(rel_end) = xml[abs_start..].find("</item>") else {
            return Err(format!("malformed Burp XML: unclosed <item> at index {item_idx}"));
        };
        let block = &xml[abs_start..abs_start + rel_end];
        cursor = abs_start + rel_end + "</item>".len();
        item_idx += 1;

        let scheme = extract_xml_tag(block, "protocol")
            .map(|(_, v)| strip_cdata(&v))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "http".into());
        let host = extract_xml_tag(block, "host")
            .map(|(_, v)| strip_cdata(&v))
            .unwrap_or_default();
        let port = extract_xml_tag(block, "port")
            .and_then(|(_, v)| strip_cdata(&v).parse::<u16>().ok())
            .unwrap_or(if scheme.eq_ignore_ascii_case("https") { 443 } else { 80 });
        let method = extract_xml_tag(block, "method")
            .map(|(_, v)| strip_cdata(&v))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "GET".into());
        let full_path = extract_xml_tag(block, "path")
            .map(|(_, v)| strip_cdata(&v))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/".into());
        let (path, query) = match full_path.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (full_path, String::new()),
        };

        let req_raw = match extract_xml_tag(block, "request") {
            Some((attrs, body)) => {
                let inner = strip_cdata(&body);
                if attrs.to_ascii_lowercase().contains("base64=\"true\"") {
                    let clean: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
                    STANDARD
                        .decode(&clean)
                        .map_err(|e| format!("Burp XML item #{item_idx} invalid request base64: {e}"))?
                } else {
                    inner.into_bytes()
                }
            }
            None => Vec::new(),
        };
        let resp_raw = match extract_xml_tag(block, "response") {
            Some((attrs, body)) => {
                let inner = strip_cdata(&body);
                if inner.is_empty() {
                    Vec::new()
                } else if attrs.to_ascii_lowercase().contains("base64=\"true\"") {
                    let clean: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
                    STANDARD
                        .decode(&clean)
                        .map_err(|e| format!("Burp XML item #{item_idx} invalid response base64: {e}"))?
                } else {
                    inner.into_bytes()
                }
            }
            None => Vec::new(),
        };

        let status_code = extract_xml_tag(block, "status")
            .and_then(|(_, v)| strip_cdata(&v).parse::<u16>().ok());
        let content_type = extract_xml_tag(block, "mimetype")
            .map(|(_, v)| strip_cdata(&v))
            .unwrap_or_default();
        let notes = extract_xml_tag(block, "comment")
            .map(|(_, v)| strip_cdata(&v))
            .unwrap_or_default();
        let created_at_ms = extract_xml_tag(block, "time")
            .and_then(|(_, v)| chrono::DateTime::parse_from_rfc2822(&strip_cdata(&v)).ok())
            .map(|dt| dt.timestamp_millis())
            .unwrap_or_else(crate::attribution::now_ms);
        let http_version = parse_raw_request(&req_raw)
            .map(|p| p.version)
            .unwrap_or_else(|_| "HTTP/1.1".into());

        if host.is_empty() {
            return Err(format!("Burp XML item #{item_idx} missing <host>"));
        }

        out.push(InterchangeExchange {
            scheme,
            host,
            port,
            method,
            path,
            query,
            http_version,
            status_code,
            content_type,
            duration_ms: 0,
            created_at_ms,
            req_raw,
            resp_raw,
            notes,
        });
    }

    Ok((out, burp_xml_loss_report()))
}

fn split_http_url(url: &str) -> Result<(String, String, u16, String, String), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("URL '{url}' missing scheme"))?;
    let scheme_l = scheme.to_ascii_lowercase();
    let default_port = if scheme_l == "https" { 443 } else { 80 };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port_num) = p.parse::<u16>() {
            (h.to_string(), port_num)
        } else {
            (authority.to_string(), default_port)
        }
    } else {
        (authority.to_string(), default_port)
    };
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (path_and_query.to_string(), String::new()),
    };
    Ok((scheme_l, host, port, path, query))
}

pub fn parsed_headers_or_empty(raw: &[u8], is_request: bool) -> Vec<RawHeader> {
    if is_request {
        parse_raw_request(raw).map(|p| p.headers).unwrap_or_default()
    } else {
        parse_raw_response(raw).map(|p| p.headers).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_seal_verify_detects_tampering_schema_and_size_limits() {
        let payload = ArchivePayload {
            project_id: "p1".into(),
            project_name: "Demo".into(),
            project_description: "test".into(),
            created_by: "fabian".into(),
            exported_at_ms: 1_700_000_000_000,
            redacted: false,
            redactions_applied: 0,
            tasks: Vec::new(),
            scope_rules: Vec::new(),
            rewrite_rules: Vec::new(),
            exchanges: vec![ArchiveExchangeItem {
                id: "e1".into(),
                sequence_num: 1,
                scheme: "https".into(),
                host: "app.local".into(),
                port: 443,
                method: "POST".into(),
                path: "/bin".into(),
                query: String::new(),
                http_version: "HTTP/1.1".into(),
                status_code: Some(200),
                content_type: "application/octet-stream".into(),
                duration_ms: 12,
                req_raw_base64: STANDARD.encode(b"POST /bin HTTP/1.1\r\nHost: app.local\r\n\r\n\x00\xff\xfe"),
                resp_raw_base64: STANDARD.encode(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n\x01\x02\x03"),
                req_original_raw_base64: String::new(),
                resp_original_raw_base64: String::new(),
                interim_responses_base64: vec![STANDARD.encode(b"HTTP/1.1 100 Continue\r\n\r\n")],
                source: "proxy".into(),
                actor_name: "fabian".into(),
                actor_kind: "agent".into(),
                attribution_basis: "agent_token".into(),
                task_id: None,
                parent_exchange_id: None,
                in_scope: true,
                intercepted: false,
                modified: false,
                is_websocket: false,
                tags: vec!["binary".into()],
                notes: "exact bytes".into(),
                error_text: String::new(),
                attempt_state: "completed".into(),
                failure_stage: String::new(),
                transforms: Vec::new(),
                truncated: false,
                created_at_ms: 1_700_000_000_000,
            }],
            ws_frames: Vec::new(),
            findings: Vec::new(),
            replay_sessions: Vec::new(),
            pending_job_dispositions: vec![ArchivePendingJobDisposition {
                job_id: "j1".into(),
                job_kind: "fuzz".into(),
                original_status: "running".into(),
                restored_disposition: "interrupted".into(),
            }],
            metadata_configs: BTreeMap::new(),
        };

        let archive = SpidertronArchive::seal(payload).unwrap();
        assert_eq!(archive.signature_status, "unsigned_content_hash_only");
        let json = serde_json::to_string(&archive).unwrap();

        let parsed = SpidertronArchive::parse_and_verify(&json, DEFAULT_MAX_ARCHIVE_BYTES).unwrap();
        assert_eq!(parsed.content_sha256, archive.content_sha256);

        // Oversized rejected
        assert!(SpidertronArchive::parse_and_verify(&json, 16).is_err());

        // Tampered payload rejected
        let tampered = json.replace("Demo", "Tampered");
        let err = SpidertronArchive::parse_and_verify(&tampered, DEFAULT_MAX_ARCHIVE_BYTES).unwrap_err();
        assert!(err.contains("mismatch"), "err={err}");

        // Unsupported schema version rejected
        let bad_ver = json.replace("\"archive_schema_version\":\"1\"", "\"archive_schema_version\":\"99\"");
        let err2 = SpidertronArchive::parse_and_verify(&bad_ver, DEFAULT_MAX_ARCHIVE_BYTES).unwrap_err();
        assert!(err2.contains("unsupported archive_schema_version"), "err2={err2}");
    }

    #[test]
    fn har_and_burp_xml_roundtrip_and_xxe_rejection() {
        let ex = InterchangeExchange {
            scheme: "https".into(),
            host: "shop.local".into(),
            port: 8443,
            method: "POST".into(),
            path: "/checkout".into(),
            query: "step=2".into(),
            http_version: "HTTP/1.1".into(),
            status_code: Some(201),
            content_type: "application/json".into(),
            duration_ms: 42,
            created_at_ms: 1_700_000_000_000,
            req_raw: b"POST /checkout?step=2 HTTP/1.1\r\nHost: shop.local:8443\r\nX-Weird-Case: 1\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}\x00\xff".to_vec(),
            resp_raw: b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n\r\n{\"id\":9}".to_vec(),
            notes: "checkout trace".into(),
        };

        // HAR 1.2
        let (har_json, har_loss) = export_har_1_2(&[ex.clone()]);
        assert!(!har_loss.lossless_raw_bytes);
        let (har_back, _) = import_har_1_2(&har_json).unwrap();
        assert_eq!(har_back.len(), 1);
        assert_eq!(har_back[0].host, "shop.local");
        assert_eq!(har_back[0].port, 8443);
        assert_eq!(har_back[0].status_code, Some(201));

        // Burp XML lossless binary roundtrip
        let (xml, xml_loss) = export_burp_xml(&[ex.clone()]);
        assert!(xml_loss.lossless_raw_bytes);
        let (xml_back, _) = import_burp_xml(&xml).unwrap();
        assert_eq!(xml_back.len(), 1);
        assert_eq!(xml_back[0].req_raw, ex.req_raw);
        assert_eq!(xml_back[0].resp_raw, ex.resp_raw);
        assert_eq!(xml_back[0].notes, "checkout trace");

        // XXE rejection
        let xxe = "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><items><item><host>&xxe;</host></item></items>";
        let err = import_burp_xml(xxe).unwrap_err();
        assert!(err.contains("XXE"), "err={err}");
    }
}
