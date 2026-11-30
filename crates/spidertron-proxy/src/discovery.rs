use crate::events::NodeEvent;
use crate::pools::{global_pool_manager, PoolOutcomeAction};
use crate::replay::{send_raw_request, ReplayRequestParams};
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, ActorAttribution, TrafficSource};
use spidertron_core::discovery::Soft404Baseline;
use spidertron_core::http::{decoded_body_view, find_header_end, parse_raw_response};
use spidertron_core::scope::is_in_scope;
use spidertron_store::ProjectStore;
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentDiscoveryRequest {
    pub project_id: String,
    pub target_host: String,
    pub target_port: u16,
    #[serde(default)]
    pub use_tls: bool,
    #[serde(default = "default_base_path")]
    pub base_path: String,
    #[serde(default)]
    pub candidate_paths: Vec<String>,
    #[serde(default)]
    pub candidate_params: Vec<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub pool_id: Option<String>,
    #[serde(default = "default_max_probes")]
    pub max_probes: usize,
}

fn default_base_path() -> String {
    "/".into()
}

fn default_max_probes() -> usize {
    100
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredActiveItem {
    pub kind: String, // path | query_param
    pub candidate: String,
    pub path: String,
    pub status_code: Option<u16>,
    pub content_type: String,
    pub body_len: usize,
    pub exchange_id: String,
    pub provenance: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentDiscoveryReport {
    pub baseline: Soft404Baseline,
    pub probed_count: usize,
    pub filtered_soft404_count: usize,
    pub skipped_out_of_scope: usize,
    pub stopped_reason: Option<String>,
    pub discovered: Vec<DiscoveredActiveItem>,
}

fn join_base_and_candidate(base_path: &str, candidate: &str) -> String {
    let base = base_path.trim_end_matches('/');
    let cand = candidate.trim();
    if cand.starts_with('/') {
        cand.to_string()
    } else if base.is_empty() {
        format!("/{cand}")
    } else {
        format!("{base}/{cand}")
    }
}

fn decoded_resp_body(raw: &[u8]) -> (String, String) {
    let ct = parse_raw_response(raw)
        .ok()
        .and_then(|p| {
            p.headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                .map(|h| h.value.clone())
        })
        .unwrap_or_default();
    let hdrs = parse_raw_response(raw).map(|p| p.headers).unwrap_or_default();
    let off = find_header_end(raw).map(|(_, o, _)| o).unwrap_or(raw.len());
    let decoded = decoded_body_view(raw, &hdrs, off);
    let body = String::from_utf8_lossy(&decoded[..decoded.len().min(65536)]).to_string();
    (ct, body)
}

/// Run explicitly-invoked, bounded, soft-404-calibrated active content and parameter discovery
/// strictly inside explicit project Include scope and shared PAR-10 resource pool budgets.
pub async fn run_content_discovery(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    req: ContentDiscoveryRequest,
    attribution: ActorAttribution,
) -> Result<ContentDiscoveryReport, String> {
    let scheme = if req.use_tls { "https" } else { "http" };
    let scope_rules = store
        .list_scope_rules(&req.project_id)
        .map_err(|e| e.to_string())?;
    let base_ok = is_in_scope(
        &scope_rules,
        scheme,
        &req.target_host,
        req.target_port,
        &req.base_path,
        false, // Active discovery REQUIRES explicit include scope!
    );
    if !base_ok {
        return Err(format!(
            "active discovery refused: {}://{}:{}{} is not explicitly in project Include scope",
            scheme, req.target_host, req.target_port, req.base_path
        ));
    }

    let max_probes = req.max_probes.clamp(1, 500);
    let host_hdr = if (req.use_tls && req.target_port == 443)
        || (!req.use_tls && req.target_port == 80)
    {
        req.target_host.clone()
    } else {
        format!("{}:{}", req.target_host, req.target_port)
    };

    // 1. Calibrate soft-404 wildcard baseline with 2 randomized nonexistent paths
    let nf1 = join_base_and_candidate(&req.base_path, &format!("__spdr_nf_{}", &new_id()[..10]));
    let nf2 = join_base_and_candidate(&req.base_path, &format!("__spdr_nf_{}", &new_id()[..10]));
    let mut baseline_tuples: Vec<(String, Option<u16>, String, String)> = Vec::new();
    for nf_path in [&nf1, &nf2] {
        let raw_req = format!(
            "GET {nf_path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        let out = send_raw_request(
            Arc::clone(&store),
            events.clone(),
            ReplayRequestParams {
                project_id: req.project_id.clone(),
                target_host: req.target_host.clone(),
                target_port: req.target_port,
                use_tls: req.use_tls,
                raw_request: raw_req,
                auto_content_length: false,
                source: TrafficSource::Crawler,
                attribution: attribution.clone(),
                parent_exchange_id: None,
                run_passive: false,
                connect_ip: None,
                sni_override: None,
                protocol: Default::default(),
                raw_h2_headers: None,
                session_id: req.session_id.clone(),
                protected_fields: Vec::new(),
            },
        )
        .await;
        let (ct, body) = decoded_resp_body(&out.raw_response);
        baseline_tuples.push((nf_path.clone(), out.exchange.status_code, ct, body));
    }
    let refs: Vec<(&str, Option<u16>, &str, &str)> = baseline_tuples
        .iter()
        .map(|(p, s, ct, b)| (p.as_str(), *s, ct.as_str(), b.as_str()))
        .collect();
    let baseline = Soft404Baseline::from_probes(&refs);

    // 2. Probe deduplicated candidate paths
    let mut probed_count = 0usize;
    let mut filtered_soft404_count = 0usize;
    let mut skipped_out_of_scope = 0usize;
    let mut stopped_reason: Option<String> = None;
    let mut discovered = Vec::new();
    let mut seen_paths = BTreeSet::new();

    for cand in &req.candidate_paths {
        if probed_count >= max_probes {
            stopped_reason = Some(format!("reached max_probes limit ({max_probes})"));
            break;
        }
        let path = join_base_and_candidate(&req.base_path, cand);
        if !seen_paths.insert(path.clone()) {
            continue;
        }

        let lease = match global_pool_manager()
            .acquire_lease(
                store.as_ref(),
                &req.project_id,
                req.pool_id.as_deref(),
                scheme,
                &req.target_host,
                req.target_port,
                &path,
                true,
            )
            .await
        {
            Ok(l) => l,
            Err(reason) => {
                let msg = reason.to_string();
                if msg.to_ascii_lowercase().contains("scope") {
                    skipped_out_of_scope += 1;
                    continue;
                }
                stopped_reason = Some(msg);
                break;
            }
        };

        let raw_req =
            format!("GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n")
                .into_bytes();
        let out = send_raw_request(
            Arc::clone(&store),
            events.clone(),
            ReplayRequestParams {
                project_id: req.project_id.clone(),
                target_host: req.target_host.clone(),
                target_port: req.target_port,
                use_tls: req.use_tls,
                raw_request: raw_req,
                auto_content_length: false,
                source: TrafficSource::Crawler,
                attribution: attribution.clone(),
                parent_exchange_id: None,
                run_passive: false,
                connect_ip: None,
                sni_override: None,
                protocol: Default::default(),
                raw_h2_headers: None,
                session_id: req.session_id.clone(),
                protected_fields: Vec::new(),
            },
        )
        .await;
        probed_count += 1;

        if let Some(ref l) = lease {
            let timed_out = out.exchange.failure_stage.contains("timeout");
            if let PoolOutcomeAction::PauseJob(why) = global_pool_manager().record_outcome(
                store.as_ref(),
                &req.project_id,
                &l.pool_id,
                out.exchange.status_code,
                timed_out,
            ) {
                stopped_reason = Some(why);
                break;
            }
        }

        let (ct, body) = decoded_resp_body(&out.raw_response);
        if baseline.is_soft_404(out.exchange.status_code, &ct, &body, &path) {
            filtered_soft404_count += 1;
        } else {
            discovered.push(DiscoveredActiveItem {
                kind: "path".into(),
                candidate: cand.clone(),
                path,
                status_code: out.exchange.status_code,
                content_type: ct,
                body_len: body.len(),
                exchange_id: out.exchange.id,
                provenance: "active_probe".into(),
            });
        }
    }

    // 3. Optional hidden query parameter discovery against `base_path` (differential vs baseline param)
    if !req.candidate_params.is_empty() && stopped_reason.is_none() {
        let base_p = if req.base_path.is_empty() {
            "/".to_string()
        } else {
            req.base_path.clone()
        };
        let sep = if base_p.contains('?') { '&' } else { '?' };
        let ctrl_path = format!("{base_p}{sep}__spdr_p_{}=1", &new_id()[..8]);
        let ctrl_req = format!(
            "GET {ctrl_path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        let ctrl_out = send_raw_request(
            Arc::clone(&store),
            events.clone(),
            ReplayRequestParams {
                project_id: req.project_id.clone(),
                target_host: req.target_host.clone(),
                target_port: req.target_port,
                use_tls: req.use_tls,
                raw_request: ctrl_req,
                auto_content_length: false,
                source: TrafficSource::Crawler,
                attribution: attribution.clone(),
                parent_exchange_id: None,
                run_passive: false,
                connect_ip: None,
                sni_override: None,
                protocol: Default::default(),
                raw_h2_headers: None,
                session_id: req.session_id.clone(),
                protected_fields: Vec::new(),
            },
        )
        .await;
        let (ctrl_ct, ctrl_body) = decoded_resp_body(&ctrl_out.raw_response);
        let param_baseline = Soft404Baseline::from_probes(&[(
            &ctrl_path,
            ctrl_out.exchange.status_code,
            &ctrl_ct,
            &ctrl_body,
        )]);

        let mut seen_params = BTreeSet::new();
        for p in &req.candidate_params {
            if probed_count >= max_probes {
                stopped_reason = Some(format!("reached max_probes limit ({max_probes})"));
                break;
            }
            let clean = p.trim();
            if clean.is_empty() || !seen_params.insert(clean.to_string()) {
                continue;
            }
            let probe_path = format!("{base_p}{sep}{clean}=spdr_probe_val");
            let lease = match global_pool_manager()
                .acquire_lease(
                    store.as_ref(),
                    &req.project_id,
                    req.pool_id.as_deref(),
                    scheme,
                    &req.target_host,
                    req.target_port,
                    &base_p,
                    true,
                )
                .await
            {
                Ok(l) => l,
                Err(reason) => {
                    stopped_reason = Some(reason.to_string());
                    break;
                }
            };
            let raw_req = format!(
                "GET {probe_path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n"
            )
            .into_bytes();
            let out = send_raw_request(
                Arc::clone(&store),
                events.clone(),
                ReplayRequestParams {
                    project_id: req.project_id.clone(),
                    target_host: req.target_host.clone(),
                    target_port: req.target_port,
                    use_tls: req.use_tls,
                    raw_request: raw_req,
                    auto_content_length: false,
                    source: TrafficSource::Crawler,
                    attribution: attribution.clone(),
                    parent_exchange_id: None,
                    run_passive: false,
                    connect_ip: None,
                    sni_override: None,
                    protocol: Default::default(),
                    raw_h2_headers: None,
                    session_id: req.session_id.clone(),
                    protected_fields: Vec::new(),
                },
            )
            .await;
            probed_count += 1;

            if let Some(ref l) = lease {
                let _ = global_pool_manager().record_outcome(
                    store.as_ref(),
                    &req.project_id,
                    &l.pool_id,
                    out.exchange.status_code,
                    out.exchange.failure_stage.contains("timeout"),
                );
            }

            let (ct, body) = decoded_resp_body(&out.raw_response);
            let differed_from_ctrl = !param_baseline.is_soft_404(
                out.exchange.status_code,
                &ct,
                &body,
                &probe_path,
            );
            if differed_from_ctrl {
                discovered.push(DiscoveredActiveItem {
                    kind: "query_param".into(),
                    candidate: clean.to_string(),
                    path: probe_path,
                    status_code: out.exchange.status_code,
                    content_type: ct,
                    body_len: body.len(),
                    exchange_id: out.exchange.id,
                    provenance: "active_probe".into(),
                });
            } else {
                filtered_soft404_count += 1;
            }
        }
    }

    Ok(ContentDiscoveryReport {
        baseline,
        probed_count,
        filtered_soft404_count,
        skipped_out_of_scope,
        stopped_reason,
        discovered,
    })
}
