use crate::events::NodeEvent;
use crate::pools::RequestRateGate;
use crate::replay::{send_raw_request, ReplayRequestParams};
use regex::Regex;
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, ActorKind, TrafficSource};
use spidertron_core::http::{decoded_body_view, find_header_end, header_value, parse_raw_response};
use spidertron_core::scope::is_in_scope;
use spidertron_store::{ExchangeDetail, FindingRecord, ProjectStore};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast;

#[derive(Debug, Clone)]
pub struct CandidateFinding {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub severity: &'static str,
    pub category: &'static str,
    pub confidence: &'static str,
    pub description: String,
    pub evidence: String,
    pub remediation: &'static str,
}

/// Extensible passive analyzer trait for adding custom checks over recorded traffic.
pub trait PassiveCheck: Send + Sync {
    fn inspect(&self, ex: &ExchangeDetail, decoded_body: &str) -> Vec<CandidateFinding>;
}

struct BuiltinSecurityHeadersCheck;
impl PassiveCheck for BuiltinSecurityHeadersCheck {
    fn inspect(&self, ex: &ExchangeDetail, decoded_body: &str) -> Vec<CandidateFinding> {
        let mut out = Vec::new();
        let ct = ex.summary.content_type.to_ascii_lowercase();
        let is_html = ct.contains("text/html");
        let is_text_or_data = is_html || ct.contains("javascript") || ct.contains("application/json");
        let status = ex.summary.status_code.unwrap_or(0);

        if is_html && header_value(&ex.resp_headers, "content-security-policy").is_none() {
            out.push(CandidateFinding {
                rule_id: "passive.missing_csp",
                title: "Missing Content-Security-Policy header",
                severity: "low",
                category: "headers",
                confidence: "high",
                description: "HTML response does not declare a Content-Security-Policy header.".into(),
                evidence: format!("{} {} returned text/html without CSP", ex.summary.method, ex.summary.path),
                remediation: "Set a strict Content-Security-Policy header on HTML responses.",
            });
        }

        if is_html {
            let has_xfo = header_value(&ex.resp_headers, "x-frame-options").is_some();
            let has_frame_ancestors = header_value(&ex.resp_headers, "content-security-policy")
                .map(|v| v.to_ascii_lowercase().contains("frame-ancestors"))
                .unwrap_or(false);
            if !has_xfo && !has_frame_ancestors {
                out.push(CandidateFinding {
                    rule_id: "passive.missing_clickjacking_protection",
                    title: "Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
                    severity: "low",
                    category: "headers",
                    confidence: "high",
                    description: "HTML response omits both X-Frame-Options and CSP frame-ancestors directives.".into(),
                    evidence: format!("{} {} can potentially be framed cross-origin", ex.summary.method, ex.summary.path),
                    remediation: "Set Content-Security-Policy: frame-ancestors 'none' (or 'self') and/or X-Frame-Options: DENY.",
                });
            }
        }

        if is_text_or_data {
            let nosniff = header_value(&ex.resp_headers, "x-content-type-options")
                .map(|v| v.to_ascii_lowercase().contains("nosniff"))
                .unwrap_or(false);
            if !nosniff {
                out.push(CandidateFinding {
                    rule_id: "passive.missing_x_content_type_options",
                    title: "Missing X-Content-Type-Options: nosniff header",
                    severity: "info",
                    category: "headers",
                    confidence: "high",
                    description: "Response does not set X-Content-Type-Options: nosniff, allowing MIME sniffing in legacy contexts.".into(),
                    evidence: format!("{} {} ({})", ex.summary.method, ex.summary.path, ex.summary.content_type),
                    remediation: "Send X-Content-Type-Options: nosniff on HTTP responses.",
                });
            }
        }

        if ex.summary.scheme == "https"
            && header_value(&ex.resp_headers, "strict-transport-security").is_none()
        {
            out.push(CandidateFinding {
                rule_id: "passive.missing_hsts",
                title: "Missing Strict-Transport-Security header",
                severity: "low",
                category: "transport",
                confidence: "high",
                description: "HTTPS response omits Strict-Transport-Security (HSTS).".into(),
                evidence: format!("https://{}:{}{}", ex.summary.host, ex.summary.port, ex.summary.path),
                remediation: "Include Strict-Transport-Security with an appropriate max-age directive.",
            });
        }

        if ex.summary.scheme == "http" && is_html && (200..300).contains(&status) {
            out.push(CandidateFinding {
                rule_id: "passive.cleartext_http",
                title: "HTML page served over unencrypted HTTP",
                severity: "low",
                category: "transport",
                confidence: "high",
                description: "Target served an HTML response over plaintext HTTP instead of redirecting to HTTPS.".into(),
                evidence: format!("http://{}:{}{} returned HTTP {}", ex.summary.host, ex.summary.port, ex.summary.path, status),
                remediation: "Redirect HTTP traffic to HTTPS and enable HSTS.",
            });

            if let Ok(pw_re) = Regex::new(r#"(?i)<input\b[^>]*\btype\s*=\s*["']?password["']?"#) {
                if pw_re.is_match(decoded_body) {
                    out.push(CandidateFinding {
                        rule_id: "passive.cleartext_password_form",
                        title: "Password input rendered over unencrypted HTTP",
                        severity: "high",
                        category: "transport",
                        confidence: "high",
                        description: "An HTML page served over plaintext HTTP includes a password input field.".into(),
                        evidence: format!("http://{}:{}{} contains <input type=\"password\">", ex.summary.host, ex.summary.port, ex.summary.path),
                        remediation: "Serve all authentication pages and form submissions exclusively over HTTPS.",
                    });
                }
            }
        }

        if ex.summary.scheme == "https" && is_html {
            if let Ok(mix_re) = Regex::new(r#"(?i)<(?:script|iframe|form)\b[^>]*\b(?:src|action)\s*=\s*["']http://([^"'>\s]+)"#) {
                if let Some(m) = mix_re.find(decoded_body) {
                    out.push(CandidateFinding {
                        rule_id: "passive.mixed_content",
                        title: "Active mixed content referenced on HTTPS page",
                        severity: "medium",
                        category: "transport",
                        confidence: "high",
                        description: "HTTPS HTML document references an unencrypted http:// script, iframe, or form action.".into(),
                        evidence: m.as_str().chars().take(120).collect(),
                        remediation: "Serve all subresources and form targets over HTTPS.",
                    });
                }
            }
        }

        // Check software version banners in Server / X-Powered-By headers
        for hdr_name in ["server", "x-powered-by"] {
            if let Some(val) = header_value(&ex.resp_headers, hdr_name) {
                let v = val.trim();
                let has_version = v.contains('/') && v.chars().any(|c| c.is_ascii_digit());
                if has_version || hdr_name == "x-powered-by" && !v.is_empty() {
                    out.push(CandidateFinding {
                        rule_id: "passive.server_version_disclosure",
                        title: "Server or technology version disclosed in HTTP headers",
                        severity: "info",
                        category: "disclosure",
                        confidence: "high",
                        description: "Response header reveals web server or backend framework version information.".into(),
                        evidence: format!("{hdr_name}: {v}"),
                        remediation: "Suppress or minimize detailed version tokens in Server and X-Powered-By headers.",
                    });
                    break;
                }
            }
        }

        // Check overly permissive CORS
        let acao = header_value(&ex.resp_headers, "access-control-allow-origin").unwrap_or("");
        let acac = header_value(&ex.resp_headers, "access-control-allow-credentials").unwrap_or("");
        if acao.trim() == "*" && acac.eq_ignore_ascii_case("true") {
            out.push(CandidateFinding {
                rule_id: "passive.cors_wildcard_credentials",
                title: "Wildcard CORS combined with Allow-Credentials",
                severity: "high",
                category: "cors",
                confidence: "high",
                description: "Response sets Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.".into(),
                evidence: "Access-Control-Allow-Origin: * / Access-Control-Allow-Credentials: true".into(),
                remediation: "Allowlist explicit trusted origins when credentials are permitted.",
            });
        }

        // Check Set-Cookie flags
        for hdr in &ex.resp_headers {
            if hdr.name.eq_ignore_ascii_case("set-cookie") {
                let lower = hdr.value.to_ascii_lowercase();
                let mut missing = Vec::new();
                if !lower.contains("httponly") {
                    missing.push("HttpOnly");
                }
                if ex.summary.scheme == "https" && !lower.contains("secure") {
                    missing.push("Secure");
                }
                if !missing.is_empty() {
                    out.push(CandidateFinding {
                        rule_id: "passive.insecure_cookie",
                        title: "Cookie missing protective flags",
                        severity: "medium",
                        category: "session",
                        confidence: "high",
                        description: format!("Set-Cookie header omits recommended flag(s): {}", missing.join(", ")),
                        evidence: format!("Set-Cookie: {}", hdr.value),
                        remediation: "Set HttpOnly, Secure, and SameSite attributes on sensitive cookies.",
                    });
                    break;
                }
            }
        }

        // Check directory listing exposure
        if is_html && (200..300).contains(&status) {
            let lower_body = decoded_body.to_ascii_lowercase();
            if lower_body.contains("<title>index of /") || lower_body.contains("<h1>index of /") {
                out.push(CandidateFinding {
                    rule_id: "passive.directory_listing",
                    title: "Directory listing enabled",
                    severity: "medium",
                    category: "misconfiguration",
                    confidence: "high",
                    description: "Web server returned an auto-generated directory index listing files.".into(),
                    evidence: format!("{} {} returned 'Index of /'", ex.summary.method, ex.summary.path),
                    remediation: "Disable autoindex / directory browsing on web servers.",
                });
            }
        }

        out
    }
}

struct BuiltinSecretAndDisclosureCheck;
impl PassiveCheck for BuiltinSecretAndDisclosureCheck {
    fn inspect(&self, ex: &ExchangeDetail, decoded_body: &str) -> Vec<CandidateFinding> {
        let mut out = Vec::new();

        // Detect leaked secret-like tokens in responses
        let patterns: &[(&str, &str, &str)] = &[
            ("passive.leaked_aws_key", "Potential AWS Access Key in response", r"AKIA[0-9A-Z]{16}"),
            ("passive.leaked_private_key", "Private key material in response", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
            ("passive.leaked_secret_token", "Potential secret/API token exposed in response", r#"(?i)(api[_-]?key|secret[_-]?token|bearer_secret)\s*[:=]\s*["']?[A-Za-z0-9_\-]{16,}"#),
        ];

        for &(rule_id, title, pat) in patterns {
            if let Ok(re) = Regex::new(pat) {
                if let Some(m) = re.find(decoded_body) {
                    out.push(CandidateFinding {
                        rule_id,
                        title,
                        severity: "high",
                        category: "disclosure",
                        confidence: "medium",
                        description: "Response body contains a pattern matching sensitive credential or key material.".into(),
                        evidence: m.as_str().chars().take(120).collect(),
                        remediation: "Remove embedded credentials/secrets from client-visible responses and rotate exposed keys.",
                    });
                }
            }
        }

        // Detect unsigned JWT (alg: none) in request or response headers
        let combined = format!("{}\n{}", ex.req_text, ex.resp_text);
        if combined.contains("eyJhbGciOiJub25l") || combined.contains("eyJhbGciOiJOT05F") {
            out.push(CandidateFinding {
                rule_id: "passive.jwt_alg_none",
                title: "Unsigned JWT (alg: none) observed",
                severity: "high",
                category: "auth",
                confidence: "high",
                description: "A JWT header declaring alg=none was observed in traffic.".into(),
                evidence: "JWT header prefix eyJhbGciOiJub25l detected".into(),
                remediation: "Reject unsigned JWTs and enforce an explicit asymmetric/HMAC algorithm allowlist.",
            });
        }

        // Detect stack traces / verbose SQL errors
        let error_markers = [
            "Traceback (most recent call last):",
            "SQLSTATE[",
            "syntax error at or near",
            "ORA-00933",
            "java.lang.NullPointerException",
        ];
        for marker in error_markers {
            if decoded_body.contains(marker) {
                out.push(CandidateFinding {
                    rule_id: "passive.verbose_error",
                    title: "Verbose stack trace or database error disclosed",
                    severity: "medium",
                    category: "disclosure",
                    confidence: "high",
                    description: "Response discloses internal exception or database diagnostic details.".into(),
                    evidence: format!("Matched diagnostic marker: {marker}"),
                    remediation: "Return generic error responses externally and log diagnostics server-side.",
                });
                break;
            }
        }

        out
    }
}

fn is_site_wide_passive_rule(rule_id: &str) -> bool {
    matches!(
        rule_id,
        "passive.missing_csp"
            | "passive.missing_hsts"
            | "passive.missing_x_content_type_options"
            | "passive.missing_clickjacking_protection"
            | "passive.server_version_disclosure"
            | "passive.cleartext_http"
    )
}

/// Run all built-in passive analyzers asynchronously over a recorded exchange, deduplicating findings per `(project, exchange, rule_id)`.
pub fn run_passive_checks(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    project_id: &str,
    exchange_id: &str,
    task_id: Option<String>,
) -> Vec<FindingRecord> {
    run_passive_checks_with_dedup(store, events, project_id, exchange_id, task_id, None)
}

/// Run built-in passive analyzers with optional origin-level deduplication for site-wide header/transport rules
/// (used by Quickscan so crawling 40 pages on one host doesn't emit 40 duplicate header findings).
pub fn run_passive_checks_with_dedup(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    project_id: &str,
    exchange_id: &str,
    task_id: Option<String>,
    mut origin_rule_seen: Option<&mut HashSet<(String, String)>>,
) -> Vec<FindingRecord> {
    let Ok(Some(detail)) = store.get_exchange(project_id, exchange_id) else {
        return Vec::new();
    };
    if detail.resp_raw.is_empty() {
        return Vec::new();
    }

    let body_offset = find_header_end(&detail.resp_raw)
        .map(|(_, off, _)| off)
        .unwrap_or(detail.resp_raw.len());
    let decoded_bytes = decoded_body_view(&detail.resp_raw, &detail.resp_headers, body_offset);
    let decoded_body = String::from_utf8_lossy(&decoded_bytes);

    let checks: Vec<Box<dyn PassiveCheck>> = vec![
        Box::new(BuiltinSecurityHeadersCheck),
        Box::new(BuiltinSecretAndDisclosureCheck),
    ];

    let origin_key = format!(
        "{}://{}:{}",
        detail.summary.scheme, detail.summary.host, detail.summary.port
    );

    let mut created = Vec::new();
    for check in checks {
        for cand in check.inspect(&detail, &decoded_body) {
            if let Some(ref mut seen) = origin_rule_seen {
                if is_site_wide_passive_rule(cand.rule_id)
                    && !seen.insert((origin_key.clone(), cand.rule_id.to_string()))
                {
                    continue;
                }
            }
            if store
                .finding_exists(project_id, exchange_id, cand.rule_id)
                .unwrap_or(false)
            {
                continue;
            }
            let rec = FindingRecord {
                id: new_id(),
                project_id: project_id.to_string(),
                exchange_id: Some(exchange_id.to_string()),
                rule_id: cand.rule_id.to_string(),
                title: cand.title.to_string(),
                severity: cand.severity.to_string(),
                category: cand.category.to_string(),
                confidence: cand.confidence.to_string(),
                description: cand.description,
                evidence: cand.evidence,
                remediation: cand.remediation.to_string(),
                status: "open".into(),
                actor_name: "scanner-passive".into(),
                actor_kind: ActorKind::Engine,
                task_id: task_id.clone(),
                created_at_ms: now_ms(),
            };
            if let Ok(saved) = store.insert_finding(&rec) {
                let _ = events.send(NodeEvent::FindingRecorded(saved.clone()));
                created.push(saved);
            }
        }
    }
    created
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveScanRequest {
    pub project_id: String,
    pub exchange_id: String,
    pub attribution: ActorAttribution,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveScanSummary {
    pub probes_sent: usize,
    pub findings: Vec<FindingRecord>,
}

/// Active scanner running bounded verification probes strictly against explicitly in-scope targets.
/// Refuses out-of-scope targets and logs EVERY probe request+response into `exchanges`.
pub async fn run_active_scan(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest,
) -> Result<ActiveScanSummary, String> {
    run_active_scan_with_limits(store, events, req, usize::MAX, None, None).await
}

/// Reuse the existing probe engine for a bounded crawl audit.
pub async fn run_active_scan_with_limits(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest,
    max_probes: usize,
    rate_gate: Option<&RequestRateGate>,
    cancelled: Option<&AtomicBool>,
) -> Result<ActiveScanSummary, String> {
    let base = store
        .get_exchange(&req.project_id, &req.exchange_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("exchange {} not found", req.exchange_id))?;
    if base.req_raw.is_empty() || parse_raw_response(&base.resp_raw).is_err() {
        return Err("active scan requires a recorded request and valid baseline response".into());
    }

    let scope_rules = store
        .list_scope_rules(&req.project_id)
        .map_err(|e| e.to_string())?;
    let in_scope = is_in_scope(
        &scope_rules,
        &base.summary.scheme,
        &base.summary.host,
        base.summary.port,
        &base.summary.path,
        false, // Active scanning REQUIRES explicit include scope!
    );
    if !in_scope {
        return Err(format!(
            "active scan refused: {}://{}:{}{} is not explicitly in project scope",
            base.summary.scheme, base.summary.host, base.summary.port, base.summary.path
        ));
    }

    let use_tls = base.summary.scheme == "https";
    let mut probes_sent = 0usize;
    let mut findings = Vec::new();
    let baseline_body = response_body_text(&base.resp_raw);
    let baseline_sql_error = sql_error_signature(&baseline_body);
    let baseline_probe_header = has_probe_header(&base.resp_raw);

    // Parse query parameters to probe (or inject a synthetic test parameter if none present)
    let mut param_names: Vec<String> = if base.summary.query.is_empty() {
        vec!["q".to_string()]
    } else {
        base.summary
            .query
            .split('&')
            .filter_map(|kv| kv.split_once('=').map(|(k, _)| k.to_string()))
            .filter(|k| !k.is_empty())
            .collect()
    };
    if param_names.is_empty() {
        param_names.push("q".to_string());
    }

    let probes: &[(&str, &str, &str, &str, &str, &str)] = &[
        (
            "active.reflected_html_marker",
            "Unencoded HTML reflection detected",
            "high",
            "xss",
            "spdr_ref_\"'><probe>",
            "spdr_ref_\"'><probe>",
        ),
        (
            "active.sql_error_anomaly",
            "Database syntax error triggered by quote probe",
            "high",
            "sqli",
            "'\"`",
            "sql",
        ),
        (
            "active.header_injection_check",
            "CRLF header reflection / response splitting signal",
            "high",
            "header_injection",
            "spdr%0d%0aX-Spidertron-Probe:1",
            "x-spidertron-probe",
        ),
    ];

    'outer: for param in param_names.iter().take(6) {
        for &(rule_id, title, severity, category, payload, indicator) in probes {
            if probes_sent >= max_probes
                || cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst))
            {
                break 'outer;
            }
            // Re-verify live project scope and acquire shared resource pool lease before EVERY probe!
            let lease = match crate::pools::global_pool_manager()
                .acquire_lease(
                    store.as_ref(),
                    &req.project_id,
                    None,
                    &base.summary.scheme,
                    &base.summary.host,
                    base.summary.port,
                    &base.summary.path,
                    true,
                )
                .await
            {
                Ok(l) => l,
                Err(_) => break 'outer,
            };
            if let Some(gate) = rate_gate {
                if let Some(flag) = cancelled {
                    tokio::select! {
                        _ = gate.wait() => {},
                        _ = async {
                            while !flag.load(Ordering::SeqCst) {
                                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            }
                        } => break 'outer,
                    }
                } else {
                    gate.wait().await;
                }
            }
            if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                break 'outer;
            }
            let live_rules = store.list_scope_rules(&req.project_id).map_err(|e| e.to_string())?;
            if !is_in_scope(
                &live_rules,
                &base.summary.scheme,
                &base.summary.host,
                base.summary.port,
                &base.summary.path,
                false,
            ) {
                break 'outer;
            }

            let mutated_raw = mutate_query_param(&base.req_raw, param, payload);
            let outcome = send_raw_request(
                Arc::clone(&store),
                events.clone(),
                ReplayRequestParams {
                    project_id: req.project_id.clone(),
                    target_host: base.summary.host.clone(),
                    target_port: base.summary.port,
                    use_tls,
                    raw_request: mutated_raw,
                    auto_content_length: true,
                    source: TrafficSource::Scanner,
                    attribution: req.attribution.clone(),
                    parent_exchange_id: Some(base.summary.id.clone()),
                    run_passive: false,
                    connect_ip: None,
                    sni_override: None,
                    protocol: Default::default(),
                    raw_h2_headers: None,
                    session_id: None,
                    protected_fields: Vec::new(),
                },
            )
            .await;

            if let Some(ref l) = lease {
                let timed_out = outcome.exchange.failure_stage.contains("timeout")
                    || outcome.error_text.to_ascii_lowercase().contains("timeout");
                if matches!(
                    crate::pools::global_pool_manager().record_outcome(
                        store.as_ref(),
                        &req.project_id,
                        &l.pool_id,
                        outcome.exchange.status_code,
                        timed_out,
                    ),
                    crate::pools::PoolOutcomeAction::PauseJob(_)
                ) {
                    probes_sent += 1;
                    break 'outer;
                }
            }
            probes_sent += 1;

            if outcome.raw_response.is_empty() {
                continue;
            }
            let response_body = response_body_text(&outcome.raw_response);
            let observed_signal = match rule_id {
                "active.reflected_html_marker" => {
                    (is_html_response(&outcome.raw_response)
                        && response_body.contains(indicator)
                        && !baseline_body.contains(indicator))
                        .then_some(indicator)
                }
                "active.sql_error_anomaly" => {
                    sql_error_signature(&response_body).filter(|_| baseline_sql_error.is_none())
                }
                "active.header_injection_check" => {
                    (has_probe_header(&outcome.raw_response) && !baseline_probe_header)
                        .then_some("X-Spidertron-Probe response header")
                }
                _ => None,
            };

            if let Some(observed_signal) = observed_signal {
                let rec = FindingRecord {
                    id: new_id(),
                    project_id: req.project_id.clone(),
                    exchange_id: Some(outcome.exchange.id.clone()),
                    rule_id: rule_id.into(),
                    title: title.into(),
                    severity: severity.into(),
                    category: category.into(),
                    confidence: "medium".into(),
                    description: format!(
                        "A probe on parameter `{param}` produced a new `{rule_id}` response signal against {}:{}{}. This is a lead requiring manual confirmation.",
                        base.summary.host, base.summary.port, base.summary.path
                    ),
                    evidence: format!(
                        "Probe exchange #{} ({}) showed `{observed_signal}`; baseline exchange #{} ({}) did not show the same signal",
                        outcome.exchange.sequence_num, outcome.exchange.id,
                        base.summary.sequence_num, base.summary.id
                    ),
                    remediation: "Validate, contextually encode, or parameterize untrusted input before rendering or executing queries.".into(),
                    status: "open".into(),
                    actor_name: req.attribution.actor_name.clone(),
                    actor_kind: req.attribution.actor_kind.clone(),
                    task_id: req.attribution.task_id.clone(),
                    created_at_ms: now_ms(),
                };
                if let Ok(saved) = store.insert_finding(&rec) {
                    let _ = events.send(NodeEvent::FindingRecorded(saved.clone()));
                    findings.push(saved);
                }
            }
        }
    }

    Ok(ActiveScanSummary {
        probes_sent,
        findings,
    })
}

fn response_body_text(raw: &[u8]) -> String {
    let Ok(parsed) = parse_raw_response(raw) else {
        return String::new();
    };
    let Some((_, body_offset, _)) = find_header_end(raw) else {
        return String::new();
    };
    let body = decoded_body_view(raw, &parsed.headers, body_offset);
    String::from_utf8_lossy(&body[..body.len().min(512 * 1024)]).into_owned()
}

fn sql_error_signature(body: &str) -> Option<&'static str> {
    let lower = body.to_ascii_lowercase();
    if lower.contains("sqlstate") {
        Some("SQLSTATE")
    } else if lower.contains("sqlite_error") {
        Some("SQLITE_ERROR")
    } else if lower.contains("you have an error in your sql") {
        Some("MySQL syntax error")
    } else if lower.contains("sql syntax error")
        || lower.contains("database syntax error")
        || (lower.contains("odbc") && lower.contains("syntax error"))
    {
        Some("database syntax error")
    } else {
        None
    }
}

fn has_probe_header(raw: &[u8]) -> bool {
    parse_raw_response(raw)
        .map(|response| {
            response
                .headers
                .iter()
                .any(|header| header.name.eq_ignore_ascii_case("x-spidertron-probe"))
        })
        .unwrap_or(false)
}

fn is_html_response(raw: &[u8]) -> bool {
    parse_raw_response(raw)
        .ok()
        .and_then(|response| header_value(&response.headers, "content-type").map(str::to_string))
        .is_some_and(|value| {
            let content_type = value.to_ascii_lowercase();
            content_type.contains("text/html") || content_type.contains("application/xhtml+xml")
        })
}

fn mutate_query_param(raw: &[u8], param: &str, value: &str) -> Vec<u8> {
    let Some((hdr_end, _, _)) = find_header_end(raw) else {
        return raw.to_vec();
    };
    let head = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut lines = head.splitn(2, '\n');
    let first_raw = lines.next().unwrap_or("");
    let rest = lines.next().unwrap_or("");
    let has_cr = first_raw.ends_with('\r');
    let first = first_raw.trim_end_matches('\r');

    let mut parts = first.splitn(3, ' ');
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");
    let version = parts.next().unwrap_or("HTTP/1.1");

    let new_target = if let Some((path, query)) = target.split_once('?') {
        let mut replaced = false;
        let mut pairs: Vec<String> = query
            .split('&')
            .filter(|s| !s.is_empty())
            .map(|kv| {
                if let Some((k, _)) = kv.split_once('=') {
                    if k == param {
                        replaced = true;
                        return format!("{k}={value}");
                    }
                }
                kv.to_string()
            })
            .collect();
        if !replaced {
            pairs.push(format!("{param}={value}"));
        }
        format!("{path}?{}", pairs.join("&"))
    } else {
        format!("{target}?{param}={value}")
    };

    let cr = if has_cr { "\r" } else { "" };
    let mut out = Vec::with_capacity(raw.len() + value.len() + 16);
    out.extend_from_slice(format!("{method} {new_target} {version}{cr}\n{rest}").as_bytes());
    out.extend_from_slice(&raw[hdr_end..]);
    out
}
