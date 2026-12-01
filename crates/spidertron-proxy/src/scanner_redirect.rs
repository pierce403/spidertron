//! Bounded server-side open redirect check; never follows an off-scope Location.

use crate::events::NodeEvent;
use crate::pools::RequestRateGate;
use crate::scanner::{mutate_query_param, ActiveScanRequest, ActiveScanSummary};
use crate::scanner_dispatch::{ActiveProbeDispatcher, ProbeDispatch};
use crate::scanner_registry::{ActiveCheckCoverage, CheckCoverageStatus};
use spidertron_core::attribution::{new_id, now_ms};
use spidertron_core::http::parse_raw_response;
use spidertron_store::{FindingRecord, ProjectStore};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync::broadcast;

const CHECK_ID: &str = "active.server_side_open_redirect";

pub(crate) fn is_redirect_status(code: u16) -> bool {
    matches!(code, 301 | 302 | 303 | 307 | 308)
}

fn is_destination_parameter(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "next"
            | "url"
            | "redirect"
            | "redirect_url"
            | "return"
            | "return_url"
            | "returnto"
            | "continue"
            | "destination"
            | "dest"
            | "to"
            | "target"
    )
}

fn first_destination_parameter(query: &str) -> Option<&str> {
    query
        .split('&')
        .take(8)
        .filter_map(|part| part.split_once('='))
        .find(|(name, value)| is_destination_parameter(name) && !value.is_empty())
        .map(|(name, _)| name)
}

pub(crate) fn has_destination_parameter(query: &str) -> bool {
    first_destination_parameter(query).is_some()
}

fn exact_redirect_to(raw: &[u8], destination: &str) -> bool {
    let Ok(response) = parse_raw_response(raw) else {
        return false;
    };
    if !is_redirect_status(response.status_code) {
        return false;
    }
    let mut location = None;
    for header in &response.headers {
        if header.name.eq_ignore_ascii_case("location")
            && location.replace(header.value.trim()).is_some()
        {
            return false;
        }
    }
    location == Some(destination)
}

fn stop_check(
    summary: &mut ActiveScanSummary,
    mut coverage: ActiveCheckCoverage,
    status: CheckCoverageStatus,
    reason: impl Into<String>,
    incomplete: bool,
) {
    let reason = reason.into();
    coverage.status = status;
    coverage.reason = Some(reason.clone());
    summary.skipped_checks.push(format!("{CHECK_ID}: {reason}"));
    summary.incomplete |= incomplete;
    summary.check_coverage.push(coverage);
}

pub(crate) async fn run_open_redirect_check(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest,
    max_probes: usize,
    rate_gate: Option<&RequestRateGate>,
    cancelled: Option<&AtomicBool>,
    mut summary: ActiveScanSummary,
) -> Result<ActiveScanSummary, String> {
    let base = store
        .get_exchange(&req.project_id, &req.exchange_id)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "baseline exchange disappeared during audit".to_string())?;
    let mut coverage = ActiveCheckCoverage::new(CHECK_ID, &base.summary.id, "query");
    let Some(param) = first_destination_parameter(&base.summary.query) else {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "no valued URL-like query parameter",
            false,
        );
        return Ok(summary);
    };
    coverage.insertion_point = format!("query:{param}");
    if !base.summary.method.eq_ignore_ascii_case("GET")
        || !base
            .summary
            .status_code
            .is_some_and(|code| (200..300).contains(&code) || is_redirect_status(code))
    {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "baseline is not a successful GET or redirect response",
            false,
        );
        return Ok(summary);
    }
    if max_probes.saturating_sub(summary.probes_sent) < 2 {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "two-request redirect budget unavailable",
            true,
        );
        return Ok(summary);
    }

    let destinations = [
        format!("https://spdr-{}.invalid/landing", new_id()),
        format!("https://spdr-{}.invalid/landing", new_id()),
    ];
    let dispatcher = ActiveProbeDispatcher {
        store: Arc::clone(&store),
        events: events.clone(),
        request: &req,
        baseline: &base,
        rate_gate,
        cancelled,
    };
    let mut responses = Vec::with_capacity(2);
    for destination in &destinations {
        let raw_request = mutate_query_param(&base.req_raw, param, destination);
        let outcome = match dispatcher.send(raw_request).await? {
            ProbeDispatch::Sent(outcome) => outcome,
            ProbeDispatch::Stopped {
                status,
                reason,
                outcome,
            } => {
                if let Some(outcome) = outcome {
                    summary.probes_sent += 1;
                    coverage.probe_exchange_ids.push(outcome.exchange.id);
                }
                stop_check(&mut summary, coverage, status, reason, true);
                return Ok(summary);
            }
        };
        summary.probes_sent += 1;
        coverage
            .probe_exchange_ids
            .push(outcome.exchange.id.clone());
        let redirected = exact_redirect_to(&outcome.raw_response, destination);
        responses.push((outcome.exchange, redirected));
    }

    coverage.status = CheckCoverageStatus::Completed;
    if responses.iter().all(|(_, redirected)| *redirected) {
        let evidence = format!(
            "Baseline exchange #{} ({}); two different synthetic off-site destinations were returned as exact Location values in 3xx responses to probes #{} ({}) and #{} ({}). Neither destination was followed by the scanner.",
            base.summary.sequence_num, base.summary.id,
            responses[0].0.sequence_num, responses[0].0.id,
            responses[1].0.sequence_num, responses[1].0.id,
        );
        let rec = FindingRecord {
            id: new_id(), project_id: req.project_id.clone(),
            exchange_id: Some(responses[1].0.id.clone()), rule_id: CHECK_ID.into(),
            title: "Server-side open redirect to arbitrary destinations".into(),
            severity: "medium".into(), category: "open_redirect".into(), confidence: "medium".into(),
            description: format!(
                "GET query parameter `{param}` on {}:{}{} accepted two unrelated external destinations. Review the saved redirects and intended trust boundary.",
                base.summary.host, base.summary.port, base.summary.path,
            ),
            evidence,
            remediation: "Allowlist intended destinations or constrain redirects to a validated same-site path.".into(),
            status: "open".into(), actor_name: req.attribution.actor_name.clone(),
            actor_kind: req.attribution.actor_kind.clone(), task_id: req.attribution.task_id.clone(),
            created_at_ms: now_ms(),
        };
        if let Ok(saved) = store.insert_finding(&rec) {
            let _ = events.send(NodeEvent::FindingRecorded(saved.clone()));
            coverage.finding_ids.push(saved.id.clone());
            summary.findings.push(saved);
        } else {
            coverage.status = CheckCoverageStatus::Error;
            coverage.reason = Some("finding could not be persisted".into());
            summary.incomplete = true;
        }
    } else {
        coverage.reason = Some("two exact off-site Location redirects were not observed".into());
    }
    summary.check_coverage.push(coverage);
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::{exact_redirect_to, first_destination_parameter, has_destination_parameter};

    #[test]
    fn only_valued_destination_query_parameters_are_selected() {
        assert_eq!(
            first_destination_parameter("q=x&return_url=%2Fhome"),
            Some("return_url")
        );
        assert_eq!(first_destination_parameter("url=&q=x"), None);
        assert!(!has_destination_parameter("q=x&file=readme"));
    }

    #[test]
    fn exact_location_requires_one_redirect_header_and_offsite_value() {
        let destination = "https://spdr-test.invalid/landing";
        let response = b"HTTP/1.1 302 Found\r\nLocation: https://spdr-test.invalid/landing\r\n\r\n";
        assert!(exact_redirect_to(response, destination));
        assert!(!exact_redirect_to(
            response,
            "https://other.invalid/landing"
        ));
        assert!(!exact_redirect_to(
            b"HTTP/1.1 200 OK\r\nLocation: https://spdr-test.invalid/landing\r\n\r\n",
            destination
        ));
        assert!(!exact_redirect_to(
            b"HTTP/1.1 302 Found\r\nLocation: /internal\r\n\r\n",
            destination
        ));
        assert!(!exact_redirect_to(b"HTTP/1.1 302 Found\r\nLocation: https://spdr-test.invalid/landing\r\nLocation: https://spdr-test.invalid/landing\r\n\r\n", destination));
    }
}
