//! Bounded HTTP callback check for server-side URL fetch behavior.

use crate::events::NodeEvent;
use crate::oast::OastManager;
use crate::pools::RequestRateGate;
use crate::scanner::{ActiveScanRequest, ActiveScanSummary};
use crate::scanner_dispatch::{ActiveProbeDispatcher, ProbeDispatch};
use crate::scanner_redirect::select_destination_input;
use crate::scanner_registry::{ActiveCheckCoverage, CheckCoverageStatus};
use spidertron_core::attribution::{new_id, now_ms};
use spidertron_core::crawl::parse_quickscan_target;
use spidertron_store::{FindingRecord, ProjectStore};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

const CHECK_ID: &str = "active.http_oast_url_fetch";

fn is_url_fetch_parameter(name: &str) -> bool {
    matches!(name.to_ascii_lowercase().as_str(),
        "url" | "uri" | "fetch" | "fetch_url" | "resource" | "resource_url"
        | "image" | "image_url" | "src" | "feed" | "feed_url" | "endpoint"
        | "target" | "webhook_url")
}

fn is_local_only_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

fn stop_check(
    summary: &mut ActiveScanSummary,
    mut coverage: ActiveCheckCoverage,
    status: CheckCoverageStatus,
    reason: &str,
    incomplete: bool,
) {
    coverage.status = status;
    coverage.reason = Some(reason.into());
    summary.skipped_checks.push(format!("{CHECK_ID}: {reason}"));
    summary.incomplete |= incomplete;
    summary.check_coverage.push(coverage);
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_http_oast_url_fetch_check(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest,
    max_probes: usize,
    rate_gate: Option<&RequestRateGate>,
    cancelled: Option<&AtomicBool>,
    mut summary: ActiveScanSummary,
    oast: Option<&OastManager>,
) -> Result<ActiveScanSummary, String> {
    let base = store.get_exchange(&req.project_id, &req.exchange_id)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "baseline exchange disappeared during audit".to_string())?;
    let mut coverage = ActiveCheckCoverage::new(CHECK_ID, &base.summary.id, "query_or_opted_in_post_value");
    let Some(input) = select_destination_input(&base, req.allow_state_changing, is_url_fetch_parameter) else {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "no valued URL-fetch GET query or opted-in validated POST form/JSON string parameter", false);
        return Ok(summary);
    };
    coverage.insertion_point = format!("{}:{}", input.kind(), input.label());
    if !base.summary.status_code.is_some_and(|status| (200..300).contains(&status)) {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "baseline is not a successful response", false);
        return Ok(summary);
    }
    let Some(oast) = oast else {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "HTTP callback manager unavailable", false);
        return Ok(summary);
    };
    let receiver = oast.status(store.as_ref());
    if !receiver.running {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "HTTP callback listener is not running", false);
        return Ok(summary);
    }
    let receiver_host = receiver.public_base_url.as_deref()
        .and_then(|url| parse_quickscan_target(url).ok())
        .map(|target| target.url.host);
    let Some(receiver_host) = receiver_host else {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Error,
            "configured HTTP callback URL is invalid", true);
        return Ok(summary);
    };
    if is_local_only_host(&receiver_host) && !is_local_only_host(&base.summary.host) {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "HTTP callback receiver URL is local-only for a remote target", false);
        return Ok(summary);
    }
    if max_probes.saturating_sub(summary.probes_sent) < 2 {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "two-request HTTP callback budget unavailable", true);
        return Ok(summary);
    }

    let dispatcher = ActiveProbeDispatcher {
        store: Arc::clone(&store), events: events.clone(), request: &req,
        baseline: &base, rate_gate, cancelled,
    };
    let mut probes = Vec::with_capacity(2);
    for ordinal in 0..2 {
        let token = oast.generate_token(store.as_ref(), &req.project_id,
            &format!("ssrf-http-probe-{}", ordinal + 1),
            &req.attribution.actor_name, req.attribution.task_id.clone(),
            Some(base.summary.id.clone()), Some(CHECK_ID.into()),
            Some(coverage.insertion_point.clone()), 300)?;
        let parsed = match parse_quickscan_target(&token.callback_url) {
            Ok(parsed) => parsed,
            Err(_) => {
                stop_check(&mut summary, coverage, CheckCoverageStatus::Error,
                    "configured HTTP callback URL is invalid", true);
                return Ok(summary);
            }
        };
        if !parsed.explicit_scheme || !matches!(parsed.url.scheme.as_str(), "http" | "https")
            || !parsed.url.query.is_empty() || !parsed.url.path.ends_with(&token.token) {
            stop_check(&mut summary, coverage, CheckCoverageStatus::Error,
                "configured HTTP callback URL is invalid", true);
            return Ok(summary);
        }
        let raw_request = input.mutate(&base.req_raw, &token.callback_url)
            .ok_or_else(|| "recorded URL-fetch input changed during audit".to_string())?;
        let outcome = match dispatcher.send_with_content_length(raw_request, input.kind() != "query").await? {
            ProbeDispatch::Sent(outcome) => outcome,
            ProbeDispatch::Stopped { status, reason, outcome } => {
                if let Some(outcome) = outcome {
                    summary.probes_sent += 1;
                    coverage.probe_exchange_ids.push(outcome.exchange.id);
                }
                stop_check(&mut summary, coverage, status, &reason, true);
                return Ok(summary);
            }
        };
        summary.probes_sent += 1;
        coverage.probe_exchange_ids.push(outcome.exchange.id.clone());
        probes.push((token.token, parsed.url.path, outcome.exchange));
    }

    // The callback can arrive after the target's response. Keep the wait bounded
    // and leave the persisted tokens for later manual correlation if it is slower.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut interactions = Vec::new();
    loop {
        interactions.clear();
        for (token, callback_path, _) in &probes {
            let matched = oast.list_project_interactions(store.as_ref(), &req.project_id, Some(token))
                .into_iter().find(|interaction| interaction.correlation_status == "correlated"
                    && !interaction.expired && interaction.method == "GET"
                    && interaction.path == callback_path.as_str()
                    && interaction.token.as_deref() == Some(token.as_str()));
            interactions.push(matched);
        }
        if interactions.iter().all(Option::is_some) || Instant::now() >= deadline { break; }
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            stop_check(&mut summary, coverage, CheckCoverageStatus::Incomplete,
                "cancelled while waiting for HTTP callbacks", true);
            return Ok(summary);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    coverage.status = CheckCoverageStatus::Completed;
    if interactions.iter().all(Option::is_some) {
        let first = interactions[0].as_ref().expect("first callback");
        let second = interactions[1].as_ref().expect("second callback");
        let rec = FindingRecord {
            id: new_id(), project_id: req.project_id.clone(),
            exchange_id: Some(probes[1].2.id.clone()), rule_id: CHECK_ID.into(),
            title: "Server-side fetch of supplied URLs observed".into(),
            severity: "medium".into(), category: "ssrf".into(), confidence: "medium".into(),
            description: "Two distinct callback URLs supplied to a URL-like input produced HTTP requests at the configured callback receiver. This demonstrates server-side URL fetching; internal reachability and sensitive response access were not tested.".into(),
            evidence: format!("Baseline exchange {}. Probe exchanges {} and {} produced distinct correlated HTTP callbacks {} and {}. Callback URLs and request contents omitted; see local OAST interactions.",
                base.summary.id, probes[0].2.id, probes[1].2.id, first.id, second.id),
            remediation: "Allowlist permitted outbound destinations, resolve and validate addresses after redirects, and restrict server egress to internal services.".into(),
            status: "open".into(), actor_name: req.attribution.actor_name.clone(),
            actor_kind: req.attribution.actor_kind.clone(), task_id: req.attribution.task_id.clone(),
            created_at_ms: now_ms(),
        };
        match store.insert_finding(&rec) {
            Ok(saved) => {
                let _ = events.send(NodeEvent::FindingRecorded(saved.clone()));
                coverage.finding_ids.push(saved.id.clone());
                summary.findings.push(saved);
            }
            Err(_) => {
                coverage.status = CheckCoverageStatus::Error;
                coverage.reason = Some("finding could not be persisted".into());
                summary.incomplete = true;
            }
        }
    } else {
        coverage.reason = Some("two distinct HTTP callbacks were not observed within two seconds; delayed interactions remain in OAST history".into());
    }
    summary.check_coverage.push(coverage);
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::{is_local_only_host, is_url_fetch_parameter};

    #[test]
    fn only_url_fetch_inputs_are_selected() {
        for name in ["url", "fetch_url", "image_url", "uri", "endpoint", "target"] {
            assert!(is_url_fetch_parameter(name));
        }
        for name in ["next", "return", "password", "user", "page"] {
            assert!(!is_url_fetch_parameter(name));
        }
    }

    #[test]
    fn local_callback_addresses_are_not_treated_as_public_receivers() {
        for host in ["localhost", "127.0.0.1", "::1", "0.0.0.0", "::"] {
            assert!(is_local_only_host(host));
        }
        for host in ["example.invalid", "192.0.2.1", "2001:db8::1"] {
            assert!(!is_local_only_host(host));
        }
    }
}
