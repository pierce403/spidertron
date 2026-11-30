use crate::events::NodeEvent;
use crate::pools::global_pool_manager;
use crate::replay::{send_raw_request, ReplayRequestParams};
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{ActorAttribution, TrafficSource};
use spidertron_core::http::{decoded_body_view, find_header_end, parse_raw_response};
use spidertron_store::ProjectStore;
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::sync::broadcast;

const META_AUTHZ_MATRICES_PREFIX: &str = "authz_matrices:";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedAccess {
    Allow,
    Deny,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthzIdentityColumn {
    pub name: String,
    pub role: String,
    /// `None` = anonymous (strips Cookie & Authorization headers before dispatch).
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthzEndpointRow {
    pub id: String,
    pub label: String,
    pub target_host: String,
    pub target_port: u16,
    #[serde(default)]
    pub use_tls: bool,
    pub raw_request_template: String,
    /// Identity name serving as the authorized owner/baseline for semantic comparison.
    #[serde(default)]
    pub baseline_identity: Option<String>,
    /// Explicit expected policy per identity name (`allow`, `deny`, `unknown`).
    #[serde(default)]
    pub expected_policy: BTreeMap<String, ExpectedAccess>,
    /// Optional sensitive data markers belonging to the protected resource (e.g., owner email/record ID).
    #[serde(default)]
    pub sensitive_markers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthzMatrixSpec {
    pub id: String,
    pub project_id: String,
    pub name: String,
    #[serde(default)]
    pub identities: Vec<AuthzIdentityColumn>,
    #[serde(default)]
    pub endpoints: Vec<AuthzEndpointRow>,
    #[serde(default)]
    pub pool_id: Option<String>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthzMatrixCell {
    pub endpoint_id: String,
    pub endpoint_label: String,
    pub identity_name: String,
    pub identity_role: String,
    pub session_id: Option<String>,
    pub expected_policy: ExpectedAccess,
    pub exchange_id: String,
    pub status_code: Option<u16>,
    pub body_len: usize,
    pub body_similarity_to_baseline: Option<f64>,
    pub matched_sensitive_markers: Vec<String>,
    /// `compliant` | `policy_violation` | `unexpected_denial` | `review_required` | `unknown_policy` | `error`
    pub verdict: String,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthzMatrixRunResult {
    pub matrix_id: String,
    pub matrix_name: String,
    pub total_cells: usize,
    pub policy_violations: usize,
    pub review_required: usize,
    pub unknown_policy: usize,
    pub compliant: usize,
    pub cells: Vec<AuthzMatrixCell>,
}

pub fn load_authz_matrices(store: &dyn ProjectStore, project_id: &str) -> Vec<AuthzMatrixSpec> {
    let key = format!("{META_AUTHZ_MATRICES_PREFIX}{project_id}");
    store
        .get_meta(&key)
        .ok()
        .flatten()
        .and_then(|j| serde_json::from_str::<Vec<AuthzMatrixSpec>>(&j).ok())
        .unwrap_or_default()
}

pub fn save_authz_matrices(
    store: &dyn ProjectStore,
    project_id: &str,
    items: &[AuthzMatrixSpec],
) -> Result<(), String> {
    let key = format!("{META_AUTHZ_MATRICES_PREFIX}{project_id}");
    let json = serde_json::to_string(items).map_err(|e| e.to_string())?;
    store.set_meta(&key, &json).map_err(|e| e.to_string())
}

/// Strip existing `Cookie` and `Authorization` headers so each identity column starts from a clean slate
/// and never leaks credentials from the recorded template or another identity.
fn strip_auth_headers(raw: &[u8]) -> Vec<u8> {
    let Some((hdr_end, body_off, _)) = find_header_end(raw) else {
        return raw.to_vec();
    };
    let head = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut kept = Vec::new();
    for (idx, line) in head.split('\n').enumerate() {
        let trimmed = line.strip_suffix('\r').unwrap_or(line);
        if idx > 0 {
            if let Some((name, _)) = trimmed.split_once(':') {
                let low = name.trim().to_ascii_lowercase();
                if low == "cookie" || low == "authorization" || low == "proxy-authorization" {
                    continue;
                }
            }
        }
        kept.push(line);
    }
    let mut out = kept.join("\n").into_bytes();
    out.extend_from_slice(&raw[hdr_end..body_off]);
    out.extend_from_slice(&raw[body_off..]);
    out
}

fn decoded_body(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let hdrs = parse_raw_response(raw).map(|p| p.headers).unwrap_or_default();
    let off = find_header_end(raw).map(|(_, o, _)| o).unwrap_or(raw.len());
    let bytes = decoded_body_view(raw, &hdrs, off);
    String::from_utf8_lossy(&bytes[..bytes.len().min(128 * 1024)]).to_string()
}

fn token_jaccard_similarity(a: &str, b: &str) -> f64 {
    if a == b {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let sa: std::collections::HashSet<&str> = a.split_whitespace().collect();
    let sb: std::collections::HashSet<&str> = b.split_whitespace().collect();
    let inter = sa.intersection(&sb).count() as f64;
    let union = sa.union(&sb).count().max(1) as f64;
    inter / union
}

/// Replay every endpoint in `matrix` across every configured identity column using isolated PAR-08 sessions,
/// comparing semantic body content & sensitive markers against the explicit policy rather than treating HTTP 200 alone as a verdict.
pub async fn run_authz_matrix(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    matrix: &AuthzMatrixSpec,
    attribution: ActorAttribution,
) -> Result<AuthzMatrixRunResult, String> {
    if matrix.identities.is_empty() || matrix.endpoints.is_empty() {
        return Err("authz matrix requires at least one identity and one endpoint".into());
    }

    let mut cells = Vec::new();
    let mut policy_violations = 0usize;
    let mut review_required = 0usize;
    let mut unknown_policy = 0usize;
    let mut compliant = 0usize;

    for ep in &matrix.endpoints {
        let clean_req = strip_auth_headers(ep.raw_request_template.as_bytes());
        let scheme = if ep.use_tls { "https" } else { "http" };
        let parsed_path = spidertron_core::http::parse_raw_request(&clean_req)
            .map(|p| p.path)
            .unwrap_or_else(|_| "/".into());

        // Execute each identity column sequentially per endpoint to avoid cross-identity race confusion
        let mut raw_results: Vec<(&AuthzIdentityColumn, String, Option<u16>, String, String)> =
            Vec::new();
        for id_col in &matrix.identities {
            let lease = global_pool_manager()
                .acquire_lease(
                    store.as_ref(),
                    &matrix.project_id,
                    matrix.pool_id.as_deref(),
                    scheme,
                    &ep.target_host,
                    ep.target_port,
                    &parsed_path,
                    false,
                )
                .await
                .map_err(|r| format!("resource pool blocked authz matrix: {r}"))?;

            let out = send_raw_request(
                Arc::clone(&store),
                events.clone(),
                ReplayRequestParams {
                    project_id: matrix.project_id.clone(),
                    target_host: ep.target_host.clone(),
                    target_port: ep.target_port,
                    use_tls: ep.use_tls,
                    raw_request: clean_req.clone(),
                    auto_content_length: true,
                    source: TrafficSource::Replay,
                    attribution: attribution.clone(),
                    parent_exchange_id: None,
                    run_passive: false,
                    connect_ip: None,
                    sni_override: None,
                    protocol: Default::default(),
                    raw_h2_headers: None,
                    session_id: id_col.session_id.clone(),
                    protected_fields: Vec::new(),
                },
            )
            .await;

            if let Some(ref l) = lease {
                let _ = global_pool_manager().record_outcome(
                    store.as_ref(),
                    &matrix.project_id,
                    &l.pool_id,
                    out.exchange.status_code,
                    out.exchange.failure_stage.contains("timeout"),
                );
            }

            let body = decoded_body(&out.raw_response);
            raw_results.push((
                id_col,
                out.exchange.id,
                out.exchange.status_code,
                body,
                out.error_text,
            ));
        }

        // Resolve baseline body (either named `baseline_identity` or first identity expected `Allow`)
        let baseline_body: Option<&str> = ep
            .baseline_identity
            .as_deref()
            .and_then(|bn| {
                raw_results
                    .iter()
                    .find(|(c, _, _, _, _)| c.name == bn)
                    .map(|(_, _, _, b, _)| b.as_str())
            })
            .or_else(|| {
                raw_results
                    .iter()
                    .find(|(c, _, _, _, _)| {
                        ep.expected_policy.get(&c.name) == Some(&ExpectedAccess::Allow)
                    })
                    .map(|(_, _, _, b, _)| b.as_str())
            });

        for (id_col, eid, status, body, err) in &raw_results {
            let expected = ep
                .expected_policy
                .get(&id_col.name)
                .copied()
                .unwrap_or(ExpectedAccess::Unknown);
            let sim = baseline_body.map(|bb| token_jaccard_similarity(bb, body));
            let matched_markers: Vec<String> = ep
                .sensitive_markers
                .iter()
                .filter(|m| !m.is_empty() && body.contains(m.as_str()))
                .cloned()
                .collect();

            let (verdict, rationale) = if !err.is_empty() || status.is_none() {
                ("error".to_string(), format!("transport error: {err}"))
            } else {
                let sc = status.unwrap();
                match expected {
                    ExpectedAccess::Unknown => {
                        unknown_policy += 1;
                        (
                            "unknown_policy".to_string(),
                            format!("HTTP {sc} observed; no expected access policy declared for '{}'", id_col.name),
                        )
                    }
                    ExpectedAccess::Allow => {
                        if (200..300).contains(&sc) {
                            compliant += 1;
                            (
                                "compliant".to_string(),
                                format!("HTTP {sc} matched expected Allow policy for '{}'", id_col.name),
                            )
                        } else {
                            review_required += 1;
                            (
                                "unexpected_denial".to_string(),
                                format!("Expected Allow for '{}' but received HTTP {sc}", id_col.name),
                            )
                        }
                    }
                    ExpectedAccess::Deny => {
                        if matches!(sc, 401 | 403 | 404 | 405) {
                            compliant += 1;
                            (
                                "compliant".to_string(),
                                format!("HTTP {sc} enforced Deny policy for '{}'", id_col.name),
                            )
                        } else if (200..300).contains(&sc) {
                            let high_overlap = sim.map(|v| v >= 0.75).unwrap_or(false);
                            if !matched_markers.is_empty() || high_overlap {
                                policy_violations += 1;
                                (
                                    "policy_violation".to_string(),
                                    format!(
                                        "Denied identity '{}' received HTTP {sc} with protected resource data (similarity={:.2}, markers={:?})",
                                        id_col.name,
                                        sim.unwrap_or(0.0),
                                        matched_markers
                                    ),
                                )
                            } else {
                                // HTTP 200 alone with distinct body (e.g. JSON error envelope) is NOT an authorization verdict!
                                review_required += 1;
                                (
                                    "review_required".to_string(),
                                    format!(
                                        "Denied identity '{}' received HTTP {sc} with low semantic overlap ({:.2}) and no sensitive markers; manual review required (HTTP 200 alone is not a violation verdict)",
                                        id_col.name,
                                        sim.unwrap_or(0.0)
                                    ),
                                )
                            }
                        } else {
                            review_required += 1;
                            (
                                "review_required".to_string(),
                                format!("Denied identity '{}' received HTTP {sc}; verify semantic outcome", id_col.name),
                            )
                        }
                    }
                }
            };

            cells.push(AuthzMatrixCell {
                endpoint_id: ep.id.clone(),
                endpoint_label: ep.label.clone(),
                identity_name: id_col.name.clone(),
                identity_role: id_col.role.clone(),
                session_id: id_col.session_id.clone(),
                expected_policy: expected,
                exchange_id: eid.clone(),
                status_code: *status,
                body_len: body.len(),
                body_similarity_to_baseline: sim,
                matched_sensitive_markers: matched_markers,
                verdict,
                rationale,
            });
        }
    }

    Ok(AuthzMatrixRunResult {
        matrix_id: matrix.id.clone(),
        matrix_name: matrix.name.clone(),
        total_cells: cells.len(),
        policy_violations,
        review_required,
        unknown_policy,
        compliant,
        cells,
    })
}
