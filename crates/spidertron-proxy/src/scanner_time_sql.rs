//! Bounded PostgreSQL numeric-context time differential.
//! Timing is a lead only: scheduling, middleware, or application logic may delay a response.

use crate::events::NodeEvent;
use crate::pools::RequestRateGate;
use crate::scanner::{bounded_text_body, sql_error_signature, ActiveScanRequest, ActiveScanSummary};
use crate::scanner_dispatch::{ActiveProbeDispatcher, ProbeDispatch};
use crate::scanner_numeric_sql::select_numeric_input;
use crate::scanner_registry::{ActiveCheckCoverage, CheckCoverageStatus};
use spidertron_core::attribution::{new_id, now_ms};
use spidertron_store::{FindingRecord, ProjectStore};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync::broadcast;

const CHECK_ID: &str = "active.pg_time_sqli_numeric";
const DELAY_MS: i64 = 900;
const MIN_SEPARATION_MS: i64 = 600;
const MAX_GROUP_SPREAD_MS: i64 = 400;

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

pub(crate) async fn run_pg_time_sql_check(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest,
    max_probes: usize,
    rate_gate: Option<&RequestRateGate>,
    cancelled: Option<&AtomicBool>,
    mut summary: ActiveScanSummary,
) -> Result<ActiveScanSummary, String> {
    let base = store.get_exchange(&req.project_id, &req.exchange_id)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "baseline exchange disappeared during PostgreSQL timing audit".to_string())?;
    let mut coverage = ActiveCheckCoverage::new(CHECK_ID, &base.summary.id, "query_or_opted_in_post_numeric_value");
    let Some(input) = select_numeric_input(&base, req.allow_state_changing) else {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "no bounded numeric GET query or opted-in validated POST string or JSON number input", false);
        return Ok(summary);
    };
    coverage.insertion_point = input.insertion_point();
    if base.summary.status_code != Some(200) {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "baseline is not a successful response", false);
        return Ok(summary);
    }
    let Some(baseline_body) = bounded_text_body(&base.resp_raw) else {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "baseline has no bounded text response", false);
        return Ok(summary);
    };
    if baseline_body.is_empty() || sql_error_signature(&baseline_body).is_some() {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "baseline is empty or already contains a SQL error", false);
        return Ok(summary);
    }
    if max_probes.saturating_sub(summary.probes_sent) < 4 {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "four-request PostgreSQL timing budget unavailable", true);
        return Ok(summary);
    }

    let seed = new_id().replace('-', "");
    let first = 101 + u16::from_str_radix(&seed[..4], 16).expect("UUID hex") % 800;
    let second = 1001 + u16::from_str_radix(&seed[4..8], 16).expect("UUID hex") % 800;
    // Controls bracket the two delayed probes. Distinct arithmetic markers avoid
    // replaying a cached response while keeping each predicate true.
    let variants = [
        ("control-1", first, "0"),
        ("delay-1", first, "0.9"),
        ("delay-2", second, "0.9"),
        ("control-2", second, "0"),
    ];
    let dispatcher = ActiveProbeDispatcher {
        store: Arc::clone(&store), events: events.clone(), request: &req,
        baseline: &base, rate_gate, cancelled,
    };
    let mut responses = Vec::with_capacity(4);
    for (label, marker, seconds) in variants {
        let suffix = format!(" AND (SELECT 1 FROM pg_sleep({seconds}))=1 AND {marker}={marker}");
        let raw_request = input.mutate(&base.req_raw, &suffix)
            .ok_or_else(|| "recorded numeric input changed during PostgreSQL timing audit".to_string())?;
        let outcome = match dispatcher.send_with_content_length(raw_request, input.auto_content_length()).await? {
            ProbeDispatch::Sent(outcome) => outcome,
            ProbeDispatch::Stopped { status, reason, outcome } => {
                if let Some(outcome) = outcome {
                    summary.probes_sent += 1;
                    coverage.probe_exchange_ids.push(outcome.exchange.id);
                }
                stop_check(&mut summary, coverage, status,
                    format!("PostgreSQL timing {label}: {reason}"), true);
                return Ok(summary);
            }
        };
        summary.probes_sent += 1;
        coverage.probe_exchange_ids.push(outcome.exchange.id.clone());
        let Some(body) = bounded_text_body(&outcome.raw_response) else {
            stop_check(&mut summary, coverage, CheckCoverageStatus::Incomplete,
                format!("PostgreSQL timing {label} response exceeded the bounded text view"), true);
            return Ok(summary);
        };
        responses.push((outcome.exchange, body));
    }

    let comparable = responses.iter().all(|(exchange, body)| {
        exchange.status_code == Some(200)
            && exchange.content_type.eq_ignore_ascii_case(&base.summary.content_type)
            && body == &baseline_body && sql_error_signature(body).is_none()
    });
    let controls = [responses[0].0.duration_ms, responses[3].0.duration_ms];
    let delayed = [responses[1].0.duration_ms, responses[2].0.duration_ms];
    let max_control = controls[0].max(controls[1]);
    let min_delay = delayed[0].min(delayed[1]);
    let stable = (controls[0] - controls[1]).abs() <= MAX_GROUP_SPREAD_MS
        && (delayed[0] - delayed[1]).abs() <= MAX_GROUP_SPREAD_MS
        && (base.summary.duration_ms - controls[0]).abs() <= MAX_GROUP_SPREAD_MS;
    let detected = comparable && stable && min_delay >= max_control + MIN_SEPARATION_MS;
    coverage.status = CheckCoverageStatus::Completed;
    if detected {
        let evidence = format!(
            "Baseline exchange {} ({} ms); controls {} ({} ms) and {} ({} ms), delayed probes {} ({} ms) and {} ({} ms). All five bounded status-200 response bodies and content types matched; probe bytes remain in local exchanges.",
            base.summary.id, base.summary.duration_ms,
            responses[0].0.id, controls[0], responses[3].0.id, controls[1],
            responses[1].0.id, delayed[0], responses[2].0.id, delayed[1]);
        let rec = FindingRecord {
            id: new_id(), project_id: req.project_id.clone(),
            exchange_id: Some(responses[3].0.id.clone()), rule_id: CHECK_ID.into(),
            title: "PostgreSQL timing differential consistent with SQL injection".into(),
            severity: "high".into(), category: "sqli".into(), confidence: "medium".into(),
            description: format!("Two PostgreSQL pg_sleep probes on {} input `{}` delayed matching responses relative to bracketed controls. This is a timing lead, not proof of database execution or data access.", input.kind, input.param),
            evidence,
            remediation: "Use parameterized database queries and avoid executing untrusted input as SQL.".into(),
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
        coverage.reason = Some(format!("no stable PostgreSQL timing differential across paired controls and {DELAY_MS} ms delay probes"));
    }
    summary.check_coverage.push(coverage);
    Ok(summary)
}
