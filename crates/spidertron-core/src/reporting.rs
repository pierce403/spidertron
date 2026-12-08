pub mod owasp;

use crate::curl::to_curl_command;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const REPORT_SCHEMA_VERSION: &str = "1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionPolicy {
    #[serde(default = "default_true")]
    pub redact_auth_headers: bool,
    #[serde(default = "default_true")]
    pub redact_cookies: bool,
    #[serde(default = "default_true")]
    pub redact_jwts: bool,
    #[serde(default)]
    pub extra_header_names: Vec<String>,
    #[serde(default)]
    pub custom_regexes: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl Default for RedactionPolicy {
    fn default() -> Self {
        Self {
            redact_auth_headers: true,
            redact_cookies: true,
            redact_jwts: true,
            extra_header_names: Vec::new(),
            custom_regexes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceSnapshot {
    pub exchange_id: String,
    pub url: String,
    pub method: String,
    pub status_code: Option<u16>,
    pub req_sha256: String,
    pub resp_sha256: String,
    pub req_preview: String,
    pub resp_preview: String,
    pub curl_proof: Option<String>,
    pub redacted: bool,
    pub redactions_applied: usize,
    /// Who sent the evidence exchange (its `actor_name`), which can differ from the finding's
    /// actor. Empty when the snapshot was built without the exchange's attribution.
    #[serde(default)]
    pub sent_by_actor: String,
    #[serde(default)]
    pub sent_by_actor_kind: String,
    /// How that sender was established (`AttributionBasis::as_str()`; `unknown` for legacy rows).
    #[serde(default)]
    pub sent_by_basis: String,
}

impl EvidenceSnapshot {
    /// Records who sent the evidence exchange and how that was established.
    pub fn with_sender(mut self, attribution: &crate::attribution::ActorAttribution) -> Self {
        self.sent_by_actor = attribution.actor_name.clone();
        self.sent_by_actor_kind = attribution.actor_kind.as_str().to_string();
        self.sent_by_basis = attribution.basis.as_str().to_string();
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportFindingItem {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub category: String,
    pub confidence: String,
    pub status: String,
    pub cwe_id: Option<String>,
    pub description: String,
    pub evidence: String,
    pub remediation: String,
    pub actor_name: String,
    pub task_id: Option<String>,
    pub created_at_ms: i64,
    pub snapshot: Option<EvidenceSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingCollection {
    pub id: String,
    pub project_id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub finding_ids: Vec<String>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncompleteBodyReasons {
    pub prefix_only: u32,
    pub decode_failed: u32,
    pub unsupported_encoding: u32,
}

/// One analyzer's measurements. Several analyzers can inspect the same response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassiveBodyCoverage {
    pub check_id: String,
    pub responses_inspected: u32,
    pub bodies_incomplete: u32,
    pub reasons: IncompleteBodyReasons,
    pub reason_unavailable: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemainingCrawlQueue {
    pub navigation_urls: u32,
    pub metadata_urls: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shallowest_navigation_depth: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PageLimitStop {
    pub max_pages: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining: Option<RemainingCrawlQueue>,
}

impl PageLimitStop {
    /// Saved crawl jobs store this measurement in their stop message. Export
    /// only the known numeric fields. Other stop reasons can contain target URLs.
    pub fn from_saved_reason(reason: &str, max_pages: u32) -> Option<Self> {
        static QUEUE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
            Regex::new(r"^ \(queued navigation URLs ([0-9]{1,10}), metadata URLs ([0-9]{1,10})(?:, shallowest queued navigation depth ([0-9]{1,10}))?\)$").unwrap()
        });
        let first = reason.split("; ").next()?;
        let suffix = first.strip_prefix("crawl ").or_else(|| first.strip_prefix("browser "))?
            .strip_prefix(&format!("page limit of {max_pages} reached"))?;
        if suffix.is_empty() || suffix == " with URLs still queued" {
            return Some(Self { max_pages, remaining: None });
        }
        let fields = QUEUE.captures(suffix)?;
        let navigation_urls = fields[1].parse().ok()?;
        let metadata_urls = fields[2].parse().ok()?;
        let shallowest_navigation_depth = fields.get(3).map(|m| m.as_str().parse()).transpose().ok()?;
        if (navigation_urls == 0 && metadata_urls == 0) || (navigation_urls > 0) != shallowest_navigation_depth.is_some() {
            return None;
        }
        Some(Self { max_pages, remaining: Some(RemainingCrawlQueue {
            navigation_urls, metadata_urls, shallowest_navigation_depth,
        }) })
    }
}

/// Saved job measurements safe to share without copying target URLs or raw stop messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanCoverage {
    pub status: String,
    pub activity: String,
    pub passive_responses_submitted: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passive_body_coverage: Vec<PassiveBodyCoverage>,
    pub audit_requests_sent: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages_by_depth: Option<Vec<u32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_limit_stop: Option<PageLimitStop>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http_status_counts_by_depth: Vec<BTreeMap<String, u32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub navigation_responses_missing: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_responses_missing: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportBundle {
    pub report_schema_version: String,
    pub generator: String,
    pub generator_version: String,
    pub project_id: String,
    pub project_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_coverage: Option<ScanCoverage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owasp_evidence: Option<owasp::OwaspEvidence>,
    pub generated_at_ms: i64,
    pub redacted: bool,
    pub total_redactions_applied: usize,
    pub findings: Vec<ReportFindingItem>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReportFormat {
    Json,
    Csv,
    Sarif,
    Html,
}

impl ReportFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(ReportFormat::Json),
            "csv" => Ok(ReportFormat::Csv),
            "sarif" => Ok(ReportFormat::Sarif),
            "html" => Ok(ReportFormat::Html),
            other => Err(format!(
                "unsupported report format '{other}'; expected json, csv, sarif, or html"
            )),
        }
    }

    pub fn content_type(&self) -> &'static str {
        match self {
            ReportFormat::Json => "application/json",
            ReportFormat::Csv => "text/csv; charset=utf-8",
            ReportFormat::Sarif => "application/sarif+json",
            ReportFormat::Html => "text/html; charset=utf-8",
        }
    }

    pub fn extension(&self) -> &'static str {
        match self {
            ReportFormat::Json => "json",
            ReportFormat::Csv => "csv",
            ReportFormat::Sarif => "sarif.json",
            ReportFormat::Html => "html",
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Apply previewable secret redaction to a text block without ever mutating stored originals.
pub fn redact_text(input: &str, policy: &RedactionPolicy) -> (String, usize) {
    let mut out = input.to_string();
    let mut count = 0usize;

    let mut header_names: Vec<String> = Vec::new();
    if policy.redact_auth_headers {
        header_names.extend([
            "authorization".into(),
            "proxy-authorization".into(),
            "x-api-key".into(),
            "x-auth-token".into(),
        ]);
    }
    if policy.redact_cookies {
        header_names.extend(["cookie".into(), "set-cookie".into()]);
    }
    for extra in &policy.extra_header_names {
        let t = extra.trim().to_ascii_lowercase();
        if !t.is_empty() {
            header_names.push(t);
        }
    }

    if !header_names.is_empty() {
        let mut lines = Vec::new();
        for line in out.split('\n') {
            let trimmed_cr = line.strip_suffix('\r').unwrap_or(line);
            let had_cr = line.ends_with('\r');
            if let Some((name, _val)) = trimmed_cr.split_once(':') {
                let n_low = name.trim().to_ascii_lowercase();
                if header_names.iter().any(|h| h == &n_low) {
                    count += 1;
                    if had_cr {
                        lines.push(format!("{name}: <REDACTED>\r"));
                    } else {
                        lines.push(format!("{name}: <REDACTED>"));
                    }
                    continue;
                }
            }
            lines.push(line.to_string());
        }
        out = lines.join("\n");
    }

    if policy.redact_auth_headers {
        if let Ok(re) = Regex::new(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}") {
            let hits = re.find_iter(&out).count();
            if hits > 0 {
                count += hits;
                out = re.replace_all(&out, "$1 <REDACTED>").into_owned();
            }
        }
        if let Ok(re) = Regex::new(
            r"(?i)\b(Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token)\s*:\s*[A-Za-z0-9._~+/=-]{6,}",
        ) {
            let hits = re.find_iter(&out).count();
            if hits > 0 {
                count += hits;
                out = re.replace_all(&out, "$1: <REDACTED>").into_owned();
            }
        }
    }

    if policy.redact_cookies {
        if let Ok(re) = Regex::new(r"(?i)\b(Cookie|Set-Cookie)\s*:\s*[^<'\r\n]+") {
            let hits = re.find_iter(&out).count();
            if hits > 0 {
                count += hits;
                out = re.replace_all(&out, "$1: <REDACTED>").into_owned();
            }
        }
    }

    if policy.redact_jwts {
        if let Ok(re) = Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*") {
            let hits = re.find_iter(&out).count();
            if hits > 0 {
                count += hits;
                out = re.replace_all(&out, "<REDACTED_JWT>").into_owned();
            }
        }
    }

    for pat in &policy.custom_regexes {
        if let Ok(re) = Regex::new(pat) {
            let hits = re.find_iter(&out).count();
            if hits > 0 {
                count += hits;
                out = re.replace_all(&out, "<REDACTED>").into_owned();
            }
        }
    }

    (out, count)
}

/// Build an immutable `EvidenceSnapshot` from raw exchange bytes (optionally redacted for export).
#[allow(clippy::too_many_arguments)]
pub fn build_evidence_snapshot(
    exchange_id: &str,
    scheme: &str,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    query: &str,
    status_code: Option<u16>,
    req_raw: &[u8],
    resp_raw: &[u8],
    redaction: Option<&RedactionPolicy>,
) -> EvidenceSnapshot {
    let default_port = if scheme.eq_ignore_ascii_case("https") { 443 } else { 80 };
    let host_part = if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let url = if query.is_empty() {
        format!("{scheme}://{host_part}{path}")
    } else {
        format!("{scheme}://{host_part}{path}?{query}")
    };

    let req_sha256 = sha256_hex(req_raw);
    let resp_sha256 = sha256_hex(resp_raw);

    let req_str = String::from_utf8_lossy(&req_raw[..req_raw.len().min(8192)]).to_string();
    let resp_str = String::from_utf8_lossy(&resp_raw[..resp_raw.len().min(8192)]).to_string();
    let curl_raw = to_curl_command(scheme, host, port, req_raw).ok();

    if let Some(pol) = redaction {
        let (rq, c1) = redact_text(&req_str, pol);
        let (rs, c2) = redact_text(&resp_str, pol);
        let (curl_red, c3) = match curl_raw {
            Some(c) => {
                // Redact sensitive header values inside single-quoted `-H 'Authorization: ...'`
                let mut cur = c;
                let mut hits = 0usize;
                if pol.redact_auth_headers {
                    if let Ok(re) = Regex::new(r"(?i)(Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token):\s*[^']+") {
                        hits += re.find_iter(&cur).count();
                        cur = re.replace_all(&cur, "$1: <REDACTED>").into_owned();
                    }
                }
                if pol.redact_cookies {
                    if let Ok(re) = Regex::new(r"(?i)(Cookie):\s*[^']+") {
                        hits += re.find_iter(&cur).count();
                        cur = re.replace_all(&cur, "$1: <REDACTED>").into_owned();
                    }
                }
                let (cur2, h2) = redact_text(&cur, pol);
                (Some(cur2), hits + h2)
            }
            None => (None, 0),
        };
        EvidenceSnapshot {
            exchange_id: exchange_id.into(),
            url,
            method: method.into(),
            status_code,
            req_sha256,
            resp_sha256,
            req_preview: rq,
            resp_preview: rs,
            curl_proof: curl_red,
            redacted: true,
            redactions_applied: c1 + c2 + c3,
            sent_by_actor: String::new(),
            sent_by_actor_kind: String::new(),
            sent_by_basis: String::new(),
        }
    } else {
        EvidenceSnapshot {
            exchange_id: exchange_id.into(),
            url,
            method: method.into(),
            status_code,
            req_sha256,
            resp_sha256,
            req_preview: req_str,
            resp_preview: resp_str,
            curl_proof: curl_raw,
            redacted: false,
            redactions_applied: 0,
            sent_by_actor: String::new(),
            sent_by_actor_kind: String::new(),
            sent_by_basis: String::new(),
        }
    }
}

pub fn export_report_json(bundle: &ReportBundle) -> String {
    serde_json::to_string_pretty(bundle).unwrap_or_else(|_| "{}".into())
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn export_report_csv(bundle: &ReportBundle) -> String {
    let mut out = String::from(
        "id,rule_id,title,severity,confidence,status,category,cwe_id,url,actor,task_id,req_sha256,evidence\n",
    );
    for f in &bundle.findings {
        let url = f
            .snapshot
            .as_ref()
            .map(|s| s.url.as_str())
            .unwrap_or("");
        let req_sha = f
            .snapshot
            .as_ref()
            .map(|s| s.req_sha256.as_str())
            .unwrap_or("");
        let row = [
            csv_escape(&f.id),
            csv_escape(&f.rule_id),
            csv_escape(&f.title),
            csv_escape(&f.severity),
            csv_escape(&f.confidence),
            csv_escape(&f.status),
            csv_escape(&f.category),
            csv_escape(f.cwe_id.as_deref().unwrap_or("")),
            csv_escape(url),
            csv_escape(&f.actor_name),
            csv_escape(f.task_id.as_deref().unwrap_or("")),
            csv_escape(req_sha),
            csv_escape(&f.evidence),
        ]
        .join(",");
        out.push_str(&row);
        out.push('\n');
    }
    out
}

fn sarif_level(severity: &str) -> &'static str {
    match severity.to_ascii_lowercase().as_str() {
        "critical" | "high" => "error",
        "medium" => "warning",
        _ => "note",
    }
}

/// Export deterministic SARIF 2.1.0 report agreeing 100% on finding IDs, rules, statuses, and evidence hashes.
pub fn export_report_sarif(bundle: &ReportBundle) -> String {
    let mut seen_rules = std::collections::HashSet::new();
    let mut rules = Vec::new();
    let mut results = Vec::new();

    for f in &bundle.findings {
        if seen_rules.insert(f.rule_id.clone()) {
            rules.push(serde_json::json!({
                "id": f.rule_id,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.description },
                "help": { "text": f.remediation },
                "properties": {
                    "category": f.category,
                    "severity": f.severity,
                    "cwe": f.cwe_id,
                }
            }));
        }
        let uri = f
            .snapshot
            .as_ref()
            .map(|s| s.url.clone())
            .unwrap_or_else(|| format!("spidertron://project/{}/finding/{}", bundle.project_id, f.id));

        results.push(serde_json::json!({
            "ruleId": f.rule_id,
            "level": sarif_level(&f.severity),
            "message": {
                "text": format!("{} — {}", f.title, f.evidence)
            },
            "fingerprints": {
                "spidertronFindingId": f.id
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri }
                }
            }],
            "properties": {
                "finding_id": f.id,
                "severity": f.severity,
                "confidence": f.confidence,
                "status": f.status,
                "cwe_id": f.cwe_id,
                "actor_name": f.actor_name,
                "task_id": f.task_id,
                "req_sha256": f.snapshot.as_ref().map(|s| &s.req_sha256),
                "resp_sha256": f.snapshot.as_ref().map(|s| &s.resp_sha256),
                "evidence_sent_by": f.snapshot.as_ref().filter(|s| !s.sent_by_actor.is_empty()).map(|s| &s.sent_by_actor),
                "evidence_sent_by_basis": f.snapshot.as_ref().filter(|s| !s.sent_by_actor.is_empty()).map(|s| &s.sent_by_basis),
                "redacted": bundle.redacted,
            }
        }));
    }

    let mut sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": bundle.generator,
                    "version": bundle.generator_version,
                    "informationUri": "https://spidertron.org",
                    "rules": rules
                }
            },
            "properties": {
                "report_schema_version": bundle.report_schema_version,
                "project_id": bundle.project_id,
                "project_name": bundle.project_name,
                "generated_at_ms": bundle.generated_at_ms,
                "redacted": bundle.redacted,
            },
            "results": results
        }]
    });
    if let Some(job) = &bundle.scan_job_id {
        sarif["runs"][0]["properties"]["scan_job_id"] = serde_json::json!(job);
    }
    if let Some(coverage) = &bundle.scan_coverage {
        sarif["runs"][0]["properties"]["scan_coverage"] = serde_json::json!(coverage);
    }
    if let Some(evidence) = &bundle.owasp_evidence {
        sarif["runs"][0]["properties"]["owasp_evidence"] = serde_json::json!(evidence);
    }
    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".into())
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Export standalone printable HTML report with zero external resources and strict HTML escaping.
pub fn export_report_html(bundle: &ReportBundle) -> String {
    let mut out = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>Spidertron Security Report — {}</title>\
         <style>\
         body{{font-family:system-ui,-apple-system,sans-serif;background:#121316;color:#eceff4;margin:2rem;line-height:1.5}}\
         h1,h2,h3{{color:#ff7a18}} .meta{{color:#9aa3b2;font-size:.9rem;margin-bottom:1.5rem}}\
         .card{{background:#1b1e24;border:1px solid #2e3440;border-radius:8px;padding:1rem 1.25rem;margin-bottom:1.25rem}}\
         .badge{{display:inline-block;padding:.15rem .5rem;border-radius:4px;font-size:.78rem;font-weight:700;text-transform:uppercase;margin-right:.4rem}}\
         .sev-critical,.sev-high{{background:#7f1d1d;color:#fecaca}} .sev-medium{{background:#78350f;color:#fde68a}} .sev-low,.sev-info{{background:#1e3a5f;color:#bfdbfe}}\
         pre{{background:#0d0f12;border:1px solid #2b303b;padding:.75rem;border-radius:6px;overflow-x:auto;font-size:.82rem;white-space:pre-wrap;word-break:break-word}}\
         .owasp-evidence{{border-collapse:collapse;width:100%;font-size:.92rem}} .owasp-evidence th,.owasp-evidence td{{text-align:left;vertical-align:top;padding:.4rem;border-bottom:1px solid #888}} .owasp-evidence ul{{margin:0;padding-left:1rem}}\
         .owasp-evidence a{{color:#9acaff}} .card:target{{outline:2px solid #ff7a18;scroll-margin:1rem}}\
         @media print{{body{{background:#fff;color:#111}} .card{{background:#fff;border-color:#ccc}} pre{{background:#f5f5f5;color:#111}}}}\
         </style></head><body>\
         <h1>Spidertron Report: {}</h1>\
         <div class=\"meta\">Project ID: <code>{}</code> · Findings: {} · Redacted: {} ({} redaction(s)) · Schema v{}</div>",
        html_escape(&bundle.project_name),
        html_escape(&bundle.project_name),
        html_escape(&bundle.project_id),
        bundle.findings.len(),
        bundle.redacted,
        bundle.total_redactions_applied,
        html_escape(&bundle.report_schema_version),
    );

    if let Some(job) = &bundle.scan_job_id {
        out.push_str(&format!("<p>Scan job <code>{}</code></p>", html_escape(job)));
    }
    if let Some(scan) = &bundle.scan_coverage {
        out.push_str(&format!(
            "<h2>Scan coverage</h2><p>Scan status <strong>{}</strong> · Activity {} · Passive responses submitted {} · Audit requests sent {}</p>",
            html_escape(&scan.status), html_escape(&scan.activity.replace('_', " ")),
            scan.passive_responses_submitted, scan.audit_requests_sent,
        ));
        if !scan.passive_body_coverage.is_empty() {
            use std::fmt::Write;
            out.push_str(concat!(
                "<table><caption>Response body inspection by passive check</caption><thead><tr>",
                "<th>Check</th><th>Inspected</th><th>Incomplete</th><th>Prefix only</th>",
                "<th>Decoding failed</th><th>Unsupported encoding</th><th>Reason unavailable</th></tr></thead><tbody>",
            ));
            for row in &scan.passive_body_coverage {
                let _ = write!(out, "<tr><th scope=\"row\"><code>{}</code></th><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    html_escape(&row.check_id), row.responses_inspected, row.bodies_incomplete,
                    row.reasons.prefix_only, row.reasons.decode_failed, row.reasons.unsupported_encoding, row.reason_unavailable);
            }
            out.push_str("</tbody></table>");
        }
        if let Some(stop) = &scan.page_limit_stop {
            out.push_str(&format!("<p>Page limit of {} reached.</p>", stop.max_pages));
            if let Some(queue) = &stop.remaining {
                out.push_str(&format!(
                    "<dl><dt>Queued navigation URLs</dt><dd>{}</dd><dt>Queued metadata URLs</dt><dd>{}</dd>",
                    queue.navigation_urls, queue.metadata_urls
                ));
                if let Some(depth) = queue.shallowest_navigation_depth {
                    out.push_str(&format!("<dt>Shallowest queued navigation depth</dt><dd>{depth}</dd>"));
                }
                out.push_str("</dl>");
            }
        }
        if let Some(depths) = &scan.pages_by_depth {
            if depths.is_empty() {
                out.push_str("<p>No navigation page response captured.</p>");
            } else {
                let show_status = !scan.http_status_counts_by_depth.is_empty();
                out.push_str("<table><caption>Captured navigation pages</caption><thead><tr><th>Depth</th><th>Pages</th>");
                if show_status {
                    out.push_str("<th>HTTP responses by status</th>");
                }
                out.push_str("</tr></thead><tbody>");
                for (depth, count) in depths.iter().enumerate() {
                    out.push_str(&format!("<tr><td>{depth}</td><td>{count}</td>"));
                    if show_status {
                        let statuses = scan.http_status_counts_by_depth.get(depth)
                            .into_iter().flatten().map(|(status, total)| {
                                let label = if status == "unavailable" { "No parsed status" } else { status };
                                format!("{} × {total}", html_escape(label))
                            }).collect::<Vec<_>>().join(", ");
                        out.push_str("<td>");
                        out.push_str(if statuses.is_empty() { "—" } else { &statuses });
                        out.push_str("</td>");
                    }
                    out.push_str("</tr>");
                }
                out.push_str("</tbody></table>");
            }
        }
        if let Some(count) = scan.metadata_responses_missing {
            out.push_str(&format!("<p>Metadata attempts without a captured response: {count}</p>"));
        }
        if let Some(count) = scan.navigation_responses_missing {
            out.push_str(&format!("<p>Navigation attempts without a captured response: {count}</p>"));
        }
    }
    if let Some(evidence) = &bundle.owasp_evidence {
        use std::fmt::Write;
        let cards: std::collections::HashMap<_, _> = bundle.findings.iter().enumerate()
            .map(|(index, finding)| (finding.id.as_str(), (index + 1, finding.title.as_str())))
            .collect();
        out.push_str("<h2>OWASP Top 10 evidence</h2><p>Spidertron groups recorded observations by the <a href=\"https://top10.owasp.org/2025/\">OWASP Top 10:2025</a>. Each row describes specific checks. Whole-category coverage requires separate review.</p>");
        out.push_str("<table class=\"owasp-evidence\"><thead><tr><th scope=\"col\">Category</th><th scope=\"col\">Recorded evidence</th></tr></thead><tbody>");
        for category in &evidence.categories {
            let _ = write!(out, "<tr><th scope=\"row\">{} {}</th><td>", html_escape(&category.id), html_escape(&category.name));
            if category.rules.is_empty() {
                out.push_str("No mapped evidence");
            } else {
                out.push_str("<ul>");
                for (rule, observed) in &category.rules {
                    let _ = write!(out, "<li><code>{}</code> · {} exported findings", html_escape(rule), observed.exported_finding_ids.len());
                    if let Some(h) = &observed.header_observations {
                        let _ = write!(out, " · header observations ({} signal, {} no signal, {} inapplicable)", h.signal, h.no_signal, h.not_applicable);
                    }
                    if let Some(c) = &observed.recorded_checks {
                        let _ = write!(out, " · recorded checks ({} completed, {} skipped, {} incomplete, {} errors)", c.completed, c.skipped, c.incomplete, c.error);
                    }
                    for id in &observed.exported_finding_ids {
                        if let Some((number, title)) = cards.get(id.as_str()) {
                            let _ = write!(out, " · <a href=\"#finding-{number}\">Finding {number} — {}</a>", html_escape(title));
                        }
                    }
                    out.push_str("</li>");
                }
                out.push_str("</ul>");
            }
            out.push_str("</td></tr>");
        }
        let _ = write!(out, "</tbody></table><p>{} exported findings and {} check entries fall outside this mapping.</p>", evidence.unmapped_findings, evidence.unmapped_check_entries);
    }
    for (index, f) in bundle.findings.iter().enumerate() {
        let sev_cls = match f.severity.to_ascii_lowercase().as_str() {
            "critical" => "sev-critical",
            "high" => "sev-high",
            "medium" => "sev-medium",
            "low" => "sev-low",
            _ => "sev-info",
        };
        out.push_str(&format!(
            "<section class=\"card\" id=\"finding-{}\" tabindex=\"-1\" data-finding-id=\"{}\">\
             <div><span class=\"badge {}\">{}</span><span class=\"badge\">{}</span><span class=\"badge\">{}</span></div>\
             <h2>{}</h2>\
             <p><strong>Rule:</strong> <code>{}</code> · <strong>ID:</strong> <code>{}</code> · <strong>Actor:</strong> {}</p>\
             <p>{}</p>\
             <p><strong>Evidence:</strong></p><pre>{}</pre>\
             <p><strong>Remediation:</strong> {}</p>",
            index + 1,
            html_escape(&f.id),
            sev_cls,
            html_escape(&f.severity),
            html_escape(&f.status),
            html_escape(&f.confidence),
            html_escape(&f.title),
            html_escape(&f.rule_id),
            html_escape(&f.id),
            html_escape(&f.actor_name),
            html_escape(&f.description),
            html_escape(&f.evidence),
            html_escape(&f.remediation),
        ));
        if let Some(ref snap) = f.snapshot {
            out.push_str(&format!(
                "<p><strong>URL:</strong> <code>{}</code> · <strong>Req SHA-256:</strong> <code>{}</code></p>",
                html_escape(&snap.url),
                html_escape(&snap.req_sha256),
            ));
            if !snap.sent_by_actor.is_empty() {
                out.push_str(&format!(
                    "<p><strong>Evidence request sent by:</strong> {} ({}; attribution: {})</p>",
                    html_escape(&snap.sent_by_actor),
                    html_escape(&snap.sent_by_actor_kind),
                    html_escape(&snap.sent_by_basis),
                ));
            }
            if let Some(ref curl) = snap.curl_proof {
                out.push_str(&format!(
                    "<p><strong>Reproducible cURL Proof:</strong></p><pre>{}</pre>",
                    html_escape(curl)
                ));
            }
            out.push_str(&format!(
                "<details><summary>Request Snapshot</summary><pre>{}</pre></details>",
                html_escape(&snap.req_preview)
            ));
        }
        out.push_str("</section>");
    }

    out.push_str("</body></html>");
    out
}

pub fn render_report(bundle: &ReportBundle, format: ReportFormat) -> String {
    match format {
        ReportFormat::Json => export_report_json(bundle),
        ReportFormat::Csv => export_report_csv(bundle),
        ReportFormat::Sarif => export_report_sarif(bundle),
        ReportFormat::Html => export_report_html(bundle),
    }
}

pub fn bundle_fingerprint(bundle: &ReportBundle) -> String {
    let raw = serde_json::to_vec(bundle).unwrap_or_default();
    let _ = STANDARD.encode(&raw[..raw.len().min(16)]);
    sha256_hex(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_page_limits_export_only_recorded_numeric_fields() {
        for reason in ["browser page limit of 2 reached", "crawl page limit of 2 reached with URLs still queued"] {
            let stop = PageLimitStop::from_saved_reason(reason, 2).unwrap();
            assert_eq!(serde_json::to_value(stop).unwrap(), serde_json::json!({"max_pages":2}));
        }
        let reason = "crawl page limit of 2 reached (queued navigation URLs 0, metadata URLs 3); Metadata attempts without a captured response: 1";
        let stop = PageLimitStop::from_saved_reason(reason, 2).unwrap();
        assert_eq!(serde_json::to_value(stop).unwrap(),
            serde_json::json!({"max_pages":2,"remaining":{"navigation_urls":0,"metadata_urls":3}}));
        for invalid in [
            "browser page timed out: http://target.invalid/private",
            "crawl page limit of 20 reached",
            "crawl page limit of 2 reached (queued navigation URLs 0, metadata URLs 0)",
            "crawl page limit of 2 reached (queued navigation URLs 1, metadata URLs 0)",
            "crawl page limit of 2 reached (queued navigation URLs 1, metadata URLs 0, shallowest queued navigation depth 1) from /private",
        ] {
            assert_eq!(PageLimitStop::from_saved_reason(invalid, 2), None);
        }
    }

    #[test]
    fn depth_status_export_distinguishes_legacy_and_unparsed_responses() {
        let mut bundle: ReportBundle = serde_json::from_value(serde_json::json!({
            "report_schema_version": "1", "generator": "test", "generator_version": "1",
            "project_id": "local", "project_name": "Test", "generated_at_ms": 0,
            "redacted": true, "total_redactions_applied": 0, "findings": [],
            "scan_coverage": {"status": "completed", "activity": "crawl", "pages_by_depth": [3, 1],
                              "passive_responses_submitted": 0, "audit_requests_sent": 0}
        })).unwrap();
        let legacy = render_report(&bundle, ReportFormat::Html);
        assert!(legacy.contains("Captured navigation pages"));
        assert!(!legacy.contains("HTTP responses by status"));
        assert!(!render_report(&bundle, ReportFormat::Json).contains("http_status_counts_by_depth"));
        bundle.scan_coverage.as_mut().unwrap().http_status_counts_by_depth = vec![
            BTreeMap::from([("200".into(), 2), ("unavailable".into(), 1)]),
        ];
        let html = render_report(&bundle, ReportFormat::Html);
        assert!(html.contains("<td>200 × 2, No parsed status × 1</td>"));
        assert!(html.contains("<td>1</td><td>1</td><td>—</td>"));
    }

    #[test]
    fn multi_format_reports_agree_on_ids_escape_html_and_redact_secrets_preserving_originals() {
        let orig_req = b"GET /admin?q=<script>alert(1)</script> HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer SECRET-TOKEN-999\r\nCookie: sid=PRIVATE-COOKIE\r\n\r\n";
        let orig_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script>alert(1)</script>";

        let snap = build_evidence_snapshot(
            "ex-1",
            "https",
            "app.test",
            443,
            "GET",
            "/admin",
            "q=<script>alert(1)</script>",
            Some(200),
            orig_req,
            orig_resp,
            Some(&RedactionPolicy::default()),
        );
        assert!(snap.redacted);
        assert!(snap.redactions_applied >= 2);
        assert!(!snap.req_preview.contains("SECRET-TOKEN-999"));
        assert!(!snap.req_preview.contains("PRIVATE-COOKIE"));
        assert!(snap.req_preview.contains("<REDACTED>"));
        assert!(!snap.curl_proof.as_deref().unwrap().contains("SECRET-TOKEN-999"));
        // SHA-256 preserves immutable hash of original wire bytes!
        assert_eq!(snap.req_sha256, sha256_hex(orig_req));
        // The evidence request was unattributed proxy traffic, whoever recorded the finding.
        let snap = snap.with_sender(&crate::attribution::ActorAttribution::proxy_default(None));

        let bundle = ReportBundle {
            scan_job_id: None,
            scan_coverage: None,
            owasp_evidence: None,
            report_schema_version: REPORT_SCHEMA_VERSION.into(),
            generator: "Spidertron".into(),
            generator_version: "0.1.3".into(),
            project_id: "proj-1".into(),
            project_name: "Demo App".into(),
            generated_at_ms: 1_700_000_000_000,
            redacted: true,
            total_redactions_applied: snap.redactions_applied,
            findings: vec![ReportFindingItem {
                id: "find-101".into(),
                rule_id: "manual.xss_reflected".into(),
                title: "Reflected XSS in <q>".into(),
                severity: "high".into(),
                category: "xss".into(),
                confidence: "confirmed".into(),
                status: "confirmed".into(),
                cwe_id: Some("CWE-79".into()),
                description: "Unsanitized reflection".into(),
                evidence: "<script>alert(1)</script>".into(),
                remediation: "Encode output".into(),
                actor_name: "fabian".into(),
                task_id: Some("task-1".into()),
                created_at_ms: 1_700_000_000_000,
                snapshot: Some(snap),
            }],
        };

        let json_out = render_report(&bundle, ReportFormat::Json);
        let csv_out = render_report(&bundle, ReportFormat::Csv);
        let sarif_out = render_report(&bundle, ReportFormat::Sarif);
        let html_out = render_report(&bundle, ReportFormat::Html);

        // All 4 formats agree on finding ID and never contain redacted secrets!
        for txt in [&json_out, &csv_out, &sarif_out, &html_out] {
            assert!(txt.contains("find-101"));
            assert!(!txt.contains("SECRET-TOKEN-999"));
            assert!(!txt.contains("PRIVATE-COOKIE"));
        }
        assert!(html_out.contains("<strong>Evidence request sent by:</strong> unattributed (external; attribution: unauthenticated)"));
        assert!(json_out.contains("\"sent_by_basis\": \"unauthenticated\""));
        assert!(sarif_out.contains("\"evidence_sent_by_basis\": \"unauthenticated\""));
        assert!(!json_out.contains("owasp_evidence"));
        assert!(!sarif_out.contains("owasp_evidence"));
        assert!(!html_out.contains("OWASP Top 10 evidence"));
        assert!(!json_out.contains("scan_coverage"));
        assert!(!html_out.contains("Scan coverage"));
        assert!(!sarif_out.contains("scan_coverage"));
        // SARIF 2.1.0 structure check
        let sarif_val: serde_json::Value = serde_json::from_str(&sarif_out).unwrap();
        assert_eq!(sarif_val["version"], "2.1.0");
        assert_eq!(sarif_val["runs"][0]["results"][0]["level"], "error");
        assert_eq!(
            sarif_val["runs"][0]["results"][0]["fingerprints"]["spidertronFindingId"],
            "find-101"
        );
        // HTML strictly escapes raw script tags in evidence
        assert!(!html_out.contains("<script>alert(1)</script>"));
        assert!(html_out.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

        let mut mapped = bundle;
        let mut second = mapped.findings[0].clone();
        second.id = "other#\"target".into();
        second.title = "Header <test>".into();
        mapped.findings.push(second);
        let mut evidence = owasp::OwaspEvidence::default();
        let rule = evidence.rule_mut("passive.missing_csp").unwrap();
        rule.exported_finding_ids = vec![mapped.findings[1].id.clone(), mapped.findings[0].id.clone()];
        for finding in &mut mapped.findings {
            finding.rule_id = "passive.missing_csp".into();
        }
        mapped.owasp_evidence = Some(evidence);
        let html = export_report_html(&mapped);
        assert!(html.contains(r##"href="#finding-2">Finding 2 — Header &lt;test&gt;</a>"##));
        assert!(html.contains(r##"href="#finding-1">Finding 1 — Reflected XSS in &lt;q&gt;</a>"##));
        assert!(html.contains(r#"id="finding-2" tabindex="-1" data-finding-id="other#&quot;target""#));
    }
}
