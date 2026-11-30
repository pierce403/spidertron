use crate::http::{decoded_body_view, find_header_end, header_value, RawHeader};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct DiscoveryExchangeInput {
    pub exchange_id: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub query: String,
    pub status_code: Option<u16>,
    pub content_type: String,
    pub req_headers: Vec<RawHeader>,
    pub resp_headers: Vec<RawHeader>,
    pub req_raw: Vec<u8>,
    pub resp_raw: Vec<u8>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredComment {
    pub exchange_id: String,
    pub url: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredParameter {
    pub name: String,
    pub location: String, // query | form_input | form_hidden | json_key | cookie | header
    pub count: usize,
    pub sample_exchange_ids: Vec<String>,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechnologyHint {
    pub name: String,
    pub source: String,
    pub evidence: String,
    pub is_hint: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredEndpoint {
    pub path: String,
    pub provenance: String, // passive_traffic | passive_js_link | passive_script_src
    pub exchange_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetWorkloadEstimate {
    pub unique_endpoints: usize,
    pub unique_parameters: usize,
    pub estimated_probe_requests: usize,
    pub assumptions: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassiveSurfaceSummary {
    pub total_exchanges_scanned: usize,
    pub total_exchanges_in_project: usize,
    pub bounded_incomplete: bool,
    pub endpoints: Vec<DiscoveredEndpoint>,
    pub parameters: Vec<DiscoveredParameter>,
    pub script_urls: Vec<String>,
    pub html_comments: Vec<DiscoveredComment>,
    pub technology_hints: Vec<TechnologyHint>,
    pub workload_estimate: TargetWorkloadEstimate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceReferenceHit {
    pub exchange_id: String,
    pub url: String,
    pub match_location: String,
    pub snippet: String,
}

fn format_url(ex: &DiscoveryExchangeInput) -> String {
    let default_port = if ex.scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    let host_part = if ex.port == default_port {
        ex.host.clone()
    } else {
        format!("{}:{}", ex.host, ex.port)
    };
    if ex.query.is_empty() {
        format!("{}://{}{}", ex.scheme, host_part, ex.path)
    } else {
        format!("{}://{}{}?{}", ex.scheme, host_part, ex.path, ex.query)
    }
}

fn decoded_body_string(raw: &[u8], headers: &[RawHeader]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let body_offset = find_header_end(raw)
        .map(|(_, off, _)| off)
        .unwrap_or(raw.len());
    let decoded = decoded_body_view(raw, headers, body_offset);
    let capped = &decoded[..decoded.len().min(512 * 1024)];
    String::from_utf8_lossy(capped).to_string()
}

/// Passively extract endpoints, script references, HTML comments, hidden/form/query/JSON parameters,
/// and technology hints from captured project exchanges with explicit provenance and completeness reporting.
pub fn extract_passive_surface(
    exchanges: &[DiscoveryExchangeInput],
    total_exchanges_in_project: usize,
) -> PassiveSurfaceSummary {
    let comment_re = Regex::new(r"(?s)<!--(.*?)-->").unwrap();
    let script_src_re = Regex::new(r#"(?i)<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']"#).unwrap();
    let input_re = Regex::new(r#"(?i)<(?:input|select|textarea)\b([^>]+)>"#).unwrap();
    let name_attr_re = Regex::new(r#"(?i)\bname\s*=\s*["']?([A-Za-z0-9_.\-\[\]]+)["']?"#).unwrap();
    let hidden_attr_re = Regex::new(r#"(?i)\btype\s*=\s*["']?hidden["']?"#).unwrap();
    let meta_gen_re =
        Regex::new(r#"(?i)<meta\b[^>]*name\s*=\s*["']generator["'][^>]*content\s*=\s*["']([^"']+)["']"#)
            .unwrap();
    let js_path_re =
        Regex::new(r#"["'](/(?:api|v[0-9]+|graphql|admin|internal|static|assets)/[A-Za-z0-9_./\-:?=&%]*)["']"#)
            .unwrap();

    let mut endpoint_map: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut param_map: BTreeMap<(String, String), (usize, BTreeSet<String>, i64, i64)> =
        BTreeMap::new();
    let mut script_urls: BTreeSet<String> = BTreeSet::new();
    let mut html_comments: Vec<DiscoveredComment> = Vec::new();
    let mut tech_map: BTreeMap<(String, String), TechnologyHint> = BTreeMap::new();

    let mut record_param = |name: &str, location: &str, eid: &str, ts: i64| {
        let clean = name.trim();
        if clean.is_empty() || clean.len() > 128 {
            return;
        }
        let entry = param_map
            .entry((clean.to_string(), location.to_string()))
            .or_insert_with(|| (0, BTreeSet::new(), ts, ts));
        entry.0 += 1;
        if entry.1.len() < 10 {
            entry.1.insert(eid.to_string());
        }
        entry.2 = entry.2.min(ts);
        entry.3 = entry.3.max(ts);
    };

    for ex in exchanges {
        let url = format_url(ex);
        endpoint_map
            .entry((ex.path.clone(), "passive_traffic".into()))
            .or_default()
            .insert(ex.exchange_id.clone());

        // Query parameters
        if !ex.query.is_empty() {
            for kv in ex.query.split('&').filter(|s| !s.is_empty()) {
                let k = kv.split_once('=').map(|(a, _)| a).unwrap_or(kv);
                record_param(k, "query", &ex.exchange_id, ex.created_at_ms);
            }
        }

        // Request JSON keys
        let req_ct = header_value(&ex.req_headers, "content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        if req_ct.contains("json") {
            let req_body = decoded_body_string(&ex.req_raw, &ex.req_headers);
            if let Ok(serde_json::Value::Object(map)) = serde_json::from_str(&req_body) {
                for k in map.keys() {
                    record_param(k, "json_key", &ex.exchange_id, ex.created_at_ms);
                }
            }
        }

        // Technology hints from headers
        for hdr_name in ["server", "x-powered-by", "x-aspnet-version", "x-generator"] {
            if let Some(val) = header_value(&ex.resp_headers, hdr_name) {
                let v = val.trim();
                if !v.is_empty() {
                    tech_map
                        .entry((v.to_string(), hdr_name.to_string()))
                        .or_insert_with(|| TechnologyHint {
                            name: v.to_string(),
                            source: format!("header:{hdr_name}"),
                            evidence: format!("{hdr_name}: {v}"),
                            is_hint: true,
                            note: "Passive technology fingerprint hint; not proof of vulnerability.".into(),
                        });
                }
            }
        }

        let resp_body = decoded_body_string(&ex.resp_raw, &ex.resp_headers);
        if resp_body.is_empty() {
            continue;
        }
        let ct_low = ex.content_type.to_ascii_lowercase();

        if ct_low.contains("html") || resp_body.contains('<') {
            // HTML comments
            for cap in comment_re.captures_iter(&resp_body) {
                if html_comments.len() >= 500 {
                    break;
                }
                let text = cap.get(1).map(|m| m.as_str().trim()).unwrap_or("");
                if !text.is_empty() {
                    html_comments.push(DiscoveredComment {
                        exchange_id: ex.exchange_id.clone(),
                        url: url.clone(),
                        text: text.chars().take(300).collect(),
                    });
                }
            }

            // <script src=...>
            for cap in script_src_re.captures_iter(&resp_body) {
                if let Some(m) = cap.get(1) {
                    let s = m.as_str().trim().to_string();
                    if !s.is_empty() {
                        script_urls.insert(s.clone());
                        endpoint_map
                            .entry((s, "passive_script_src".into()))
                            .or_default()
                            .insert(ex.exchange_id.clone());
                    }
                }
            }

            // HTML form & hidden inputs
            for cap in input_re.captures_iter(&resp_body) {
                let attrs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                if let Some(nc) = name_attr_re.captures(attrs) {
                    if let Some(name_m) = nc.get(1) {
                        let loc = if hidden_attr_re.is_match(attrs) {
                            "form_hidden"
                        } else {
                            "form_input"
                        };
                        record_param(name_m.as_str(), loc, &ex.exchange_id, ex.created_at_ms);
                    }
                }
            }

            // <meta name="generator">
            for cap in meta_gen_re.captures_iter(&resp_body) {
                if let Some(m) = cap.get(1) {
                    let v = m.as_str().trim();
                    if !v.is_empty() {
                        tech_map
                            .entry((v.to_string(), "meta_generator".into()))
                            .or_insert_with(|| TechnologyHint {
                                name: v.to_string(),
                                source: "html:meta[name=generator]".into(),
                                evidence: format!("<meta name=\"generator\" content=\"{v}\">"),
                                is_hint: true,
                                note: "Passive technology fingerprint hint; not proof of vulnerability.".into(),
                            });
                    }
                }
            }
        }

        // JS / HTML embedded API paths
        if ct_low.contains("html") || ct_low.contains("javascript") || ct_low.contains("ecmascript") {
            for cap in js_path_re.captures_iter(&resp_body) {
                if let Some(m) = cap.get(1) {
                    endpoint_map
                        .entry((m.as_str().to_string(), "passive_js_link".into()))
                        .or_default()
                        .insert(ex.exchange_id.clone());
                }
            }
        }

        // Response JSON keys
        if ct_low.contains("json") {
            if let Ok(serde_json::Value::Object(map)) = serde_json::from_str(&resp_body) {
                for k in map.keys() {
                    record_param(k, "json_key", &ex.exchange_id, ex.created_at_ms);
                }
            }
        }
    }

    let endpoints: Vec<DiscoveredEndpoint> = endpoint_map
        .into_iter()
        .map(|((path, provenance), ids)| DiscoveredEndpoint {
            path,
            provenance,
            exchange_ids: ids.into_iter().take(20).collect(),
        })
        .collect();

    let parameters: Vec<DiscoveredParameter> = param_map
        .into_iter()
        .map(|((name, location), (count, ids, first, last))| DiscoveredParameter {
            name,
            location,
            count,
            sample_exchange_ids: ids.into_iter().collect(),
            first_seen_ms: first,
            last_seen_ms: last,
        })
        .collect();

    let unique_endpoints = endpoints.len();
    let unique_parameters = parameters.len();
    let estimated_probe_requests = unique_endpoints.saturating_mul(2) + unique_parameters.saturating_mul(4);

    PassiveSurfaceSummary {
        total_exchanges_scanned: exchanges.len(),
        total_exchanges_in_project,
        bounded_incomplete: total_exchanges_in_project > exchanges.len(),
        endpoints,
        parameters,
        script_urls: script_urls.into_iter().collect(),
        html_comments,
        technology_hints: tech_map.into_values().collect(),
        workload_estimate: TargetWorkloadEstimate {
            unique_endpoints,
            unique_parameters,
            estimated_probe_requests,
            assumptions: "Estimate assumes 2 baseline/path checks per endpoint + 4 parameter probes per unique parameter; hint only.".into(),
        },
    }
}

/// Locate exchanges/pages that reference a given resource path or identifier.
pub fn find_resource_references(
    exchanges: &[DiscoveryExchangeInput],
    needle: &str,
) -> Vec<ResourceReferenceHit> {
    let q = needle.trim();
    if q.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    for ex in exchanges {
        let url = format_url(ex);
        if let Some(pos) = url.find(q) {
            let start = pos.saturating_sub(24);
            let end = (pos + q.len() + 24).min(url.len());
            hits.push(ResourceReferenceHit {
                exchange_id: ex.exchange_id.clone(),
                url: url.clone(),
                match_location: "url".into(),
                snippet: url[start..end].to_string(),
            });
            continue;
        }
        if let Some(ref_hdr) = header_value(&ex.req_headers, "referer") {
            if ref_hdr.contains(q) {
                hits.push(ResourceReferenceHit {
                    exchange_id: ex.exchange_id.clone(),
                    url: url.clone(),
                    match_location: "request_referer".into(),
                    snippet: ref_hdr.chars().take(160).collect(),
                });
                continue;
            }
        }
        let body = decoded_body_string(&ex.resp_raw, &ex.resp_headers);
        if let Some(pos) = body.find(q) {
            let start = body.floor_char_boundary(pos.saturating_sub(40));
            let end = body.ceil_char_boundary((pos + q.len() + 40).min(body.len()));
            hits.push(ResourceReferenceHit {
                exchange_id: ex.exchange_id.clone(),
                url,
                match_location: "response_body".into(),
                snippet: body[start..end].to_string(),
            });
        }
    }
    hits
}

// =========================================================================
// Soft-404 / Wildcard Catch-All Baseline Calibration
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Soft404Sample {
    pub probe_path: String,
    pub status_code: Option<u16>,
    pub content_type: String,
    pub normalized_len: usize,
    pub normalized_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Soft404Baseline {
    pub samples: Vec<Soft404Sample>,
    pub wildcard_detected: bool,
}

fn normalize_for_soft404(body: &str, requested_path: &str) -> String {
    let mut s = body.to_string();
    if !requested_path.is_empty() {
        s = s.replace(requested_path, "<PATH>");
        if let Some(trimmed) = requested_path.strip_prefix('/') {
            if !trimmed.is_empty() {
                s = s.replace(trimmed, "<PATH>");
            }
        }
    }
    // Collapse whitespace runs so minor formatting differences normalize cleanly
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl Soft404Baseline {
    pub fn from_probes(probes: &[(&str, Option<u16>, &str, &str)]) -> Self {
        let mut samples = Vec::with_capacity(probes.len());
        let mut wildcard_detected = false;
        for &(path, status, ct, body) in probes {
            if let Some(sc) = status {
                if (200..400).contains(&sc) && sc != 404 {
                    wildcard_detected = true;
                }
            }
            let norm = normalize_for_soft404(body, path);
            let hash = crate::reporting::sha256_hex(norm.as_bytes());
            samples.push(Soft404Sample {
                probe_path: path.to_string(),
                status_code: status,
                content_type: ct.to_ascii_lowercase(),
                normalized_len: norm.len(),
                normalized_hash: hash,
            });
        }
        Self {
            samples,
            wildcard_detected,
        }
    }

    /// Returns `true` when a response is either an explicit 404/410 OR matches a calibrated
    /// wildcard / soft-404 baseline response (exact normalized hash, or matching status+content-type
    /// with normalized length within ±5% / 24 bytes of a wildcard baseline sample).
    pub fn is_soft_404(
        &self,
        status_code: Option<u16>,
        content_type: &str,
        body: &str,
        requested_path: &str,
    ) -> bool {
        let Some(sc) = status_code else {
            return true;
        };
        if sc == 404 || sc == 410 {
            return true;
        }
        if !self.wildcard_detected {
            return false;
        }
        let norm = normalize_for_soft404(body, requested_path);
        let norm_hash = crate::reporting::sha256_hex(norm.as_bytes());
        let ct_low = content_type.to_ascii_lowercase();

        for sample in &self.samples {
            if sample.status_code != Some(sc) {
                continue;
            }
            if sample.normalized_hash == norm_hash {
                return true;
            }
            let same_ct = sample.content_type.split(';').next().unwrap_or("").trim()
                == ct_low.split(';').next().unwrap_or("").trim();
            if same_ct {
                let diff = sample.normalized_len.abs_diff(norm.len());
                let tol = (sample.normalized_len / 20).max(24);
                if diff <= tol {
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passive_surface_extracts_comments_scripts_hidden_inputs_json_keys_and_hints() {
        let html = b"HTTP/1.1 200 OK\r\nServer: Nginx/1.25\r\nContent-Type: text/html\r\n\r\n<html><head><meta name=\"generator\" content=\"DemoCMS 3.1\"><script src=\"/static/app.js\"></script></head><body><!-- TODO: disable /internal/debug --><form><input type=\"hidden\" name=\"csrf_tok\"><input name=\"email\"></form><script>fetch('/api/v1/orders')</script></body></html>";
        let ex = DiscoveryExchangeInput {
            exchange_id: "ex-1".into(),
            scheme: "https".into(),
            host: "app.local".into(),
            port: 443,
            method: "GET".into(),
            path: "/dashboard".into(),
            query: "tab=overview".into(),
            status_code: Some(200),
            content_type: "text/html".into(),
            req_headers: Vec::new(),
            resp_headers: vec![RawHeader {
                name: "Server".into(),
                value: "Nginx/1.25".into(),
            }],
            req_raw: b"GET /dashboard?tab=overview HTTP/1.1\r\nHost: app.local\r\n\r\n".to_vec(),
            resp_raw: html.to_vec(),
            created_at_ms: 1_700_000_000_000,
        };

        let summary = extract_passive_surface(&[ex.clone()], 5);
        assert!(summary.bounded_incomplete); // 1 scanned of 5 total!
        assert_eq!(summary.html_comments.len(), 1);
        assert!(summary.html_comments[0].text.contains("/internal/debug"));
        assert!(summary.script_urls.contains(&"/static/app.js".to_string()));
        assert!(summary
            .endpoints
            .iter()
            .any(|e| e.path == "/api/v1/orders" && e.provenance == "passive_js_link"));
        assert!(summary
            .parameters
            .iter()
            .any(|p| p.name == "csrf_tok" && p.location == "form_hidden"));
        assert!(summary
            .parameters
            .iter()
            .any(|p| p.name == "tab" && p.location == "query"));
        assert!(summary
            .technology_hints
            .iter()
            .all(|h| h.is_hint && h.note.contains("not proof")));
        assert!(summary.technology_hints.len() >= 2);

        let refs = find_resource_references(&[ex], "/static/app.js");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].match_location, "response_body");
    }

    #[test]
    fn soft404_baseline_filters_reflected_wildcard_200_while_keeping_real_endpoints() {
        let baseline = Soft404Baseline::from_probes(&[
            (
                "/__spdr_nf_1111",
                Some(200),
                "text/html",
                "<html><body>Page /__spdr_nf_1111 was not found on this server.</body></html>",
            ),
            (
                "/__spdr_nf_2222",
                Some(200),
                "text/html",
                "<html><body>Page /__spdr_nf_2222 was not found on this server.</body></html>",
            ),
        ]);
        assert!(baseline.wildcard_detected);
        // Another random path returning the same catch-all template MUST be filtered!
        assert!(baseline.is_soft_404(
            Some(200),
            "text/html",
            "<html><body>Page /bogus-candidate was not found on this server.</body></html>",
            "/bogus-candidate",
        ));
        // A real hidden admin/config endpoint with distinct content MUST NOT be filtered!
        assert!(!baseline.is_soft_404(
            Some(200),
            "application/json",
            "{\"admin_panel\":true,\"features\":[\"export\",\"audit\",\"tokens\",\"users\"]}",
            "/admin-config",
        ));
    }
}
