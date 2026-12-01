//! Two-origin CORS check for credentialed arbitrary-origin reflection.

use crate::events::NodeEvent;
use crate::pools::RequestRateGate;
use crate::scanner::{ActiveScanRequest, ActiveScanSummary};
use crate::scanner_dispatch::{ActiveProbeDispatcher, ProbeDispatch};
use crate::scanner_registry::{ActiveCheckCoverage, CheckCoverageStatus};
use spidertron_core::attribution::{new_id, now_ms};
use spidertron_core::http::{find_header_end, parse_raw_response, split_raw_lines};
use spidertron_store::{FindingRecord, ProjectStore};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync::broadcast;

const CHECK_ID: &str = "active.cors_arbitrary_origin_credentials";

fn with_origin(raw: &[u8], origin: &str) -> Option<Vec<u8>> {
    let (header_end, _, line_sep) = find_header_end(raw)?;
    let mut offset = 0usize;
    let mut origin_value_span = None;
    for (line, eol) in split_raw_lines(&raw[..header_end]) {
        if let Some(colon) = line.iter().position(|&byte| byte == b':') {
            if line[..colon].eq_ignore_ascii_case(b"origin") {
                if origin_value_span.is_some() {
                    return None;
                }
                origin_value_span = Some((offset + colon + 1, offset + line.len()));
            }
        } else if line.eq_ignore_ascii_case(b"origin") {
            return None;
        }
        offset += line.len() + eol.len();
    }
    let mut out = Vec::with_capacity(raw.len() + origin.len() + 16);
    if let Some((value_start, value_end)) = origin_value_span {
        out.extend_from_slice(&raw[..value_start]);
        out.extend_from_slice(b" ");
        out.extend_from_slice(origin.as_bytes());
        out.extend_from_slice(&raw[value_end..]);
    } else {
        out.extend_from_slice(&raw[..header_end]);
        out.extend_from_slice(line_sep);
        out.extend_from_slice(b"Origin: ");
        out.extend_from_slice(origin.as_bytes());
        out.extend_from_slice(&raw[header_end..]);
    }
    Some(out)
}

fn permits_credentialed_origin(raw: &[u8], origin: &str, baseline_status: u16) -> bool {
    let Ok(response) = parse_raw_response(raw) else {
        return false;
    };
    if response.status_code != baseline_status || !(200..300).contains(&response.status_code) {
        return false;
    }
    let mut allowed_origin = None;
    let mut credentials = None;
    for header in &response.headers {
        if header
            .name
            .eq_ignore_ascii_case("access-control-allow-origin")
        {
            if allowed_origin.replace(header.value.trim()).is_some() {
                return false;
            }
        } else if header
            .name
            .eq_ignore_ascii_case("access-control-allow-credentials")
        {
            if credentials.replace(header.value.trim()).is_some() {
                return false;
            }
        }
    }
    allowed_origin == Some(origin) && credentials == Some("true")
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

pub(crate) async fn run_cors_origin_check(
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
    let mut coverage = ActiveCheckCoverage::new(CHECK_ID, &base.summary.id, "header:Origin");
    let eligible_method = base.summary.method.eq_ignore_ascii_case("GET")
        || (base.summary.method.eq_ignore_ascii_case("POST") && req.allow_state_changing);
    if !eligible_method
        || !base
            .summary
            .status_code
            .is_some_and(|code| (200..300).contains(&code))
    {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "baseline is not a successful GET or opted-in validated POST response",
            false,
        );
        return Ok(summary);
    }
    let first_origin = format!("https://spdr-{}.invalid", new_id());
    let second_origin = format!("https://spdr-{}.invalid", new_id());
    let Some(first_request) = with_origin(&base.req_raw, &first_origin) else {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "request has malformed or duplicate Origin headers",
            false,
        );
        return Ok(summary);
    };
    let Some(second_request) = with_origin(&base.req_raw, &second_origin) else {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "request has malformed or duplicate Origin headers",
            false,
        );
        return Ok(summary);
    };
    if max_probes.saturating_sub(summary.probes_sent) < 2 {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "two-request origin budget unavailable",
            true,
        );
        return Ok(summary);
    }

    let dispatcher = ActiveProbeDispatcher {
        store: Arc::clone(&store),
        events: events.clone(),
        request: &req,
        baseline: &base,
        rate_gate,
        cancelled,
    };
    let mut responses = Vec::with_capacity(2);
    for (origin, raw_request) in [
        (&first_origin, first_request),
        (&second_origin, second_request),
    ] {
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
        let permitted = permits_credentialed_origin(
            &outcome.raw_response,
            origin,
            base.summary
                .status_code
                .expect("successful baseline checked above"),
        );
        responses.push((outcome.exchange, permitted));
    }

    coverage.status = CheckCoverageStatus::Completed;
    if responses.iter().all(|(_, permitted)| *permitted) {
        let evidence = format!(
            "Baseline exchange #{} ({}); distinct Origin probes #{} ({}) and #{} ({}) each received a matching Access-Control-Allow-Origin and exact Access-Control-Allow-Credentials: true with the baseline status. This is a policy signal; browser-readable sensitive data was not confirmed.",
            base.summary.sequence_num, base.summary.id,
            responses[0].0.sequence_num, responses[0].0.id,
            responses[1].0.sequence_num, responses[1].0.id,
        );
        let rec = FindingRecord {
            id: new_id(), project_id: req.project_id.clone(),
            exchange_id: Some(responses[1].0.id.clone()),
            rule_id: CHECK_ID.into(),
            title: "Credentialed CORS reflects arbitrary origins".into(),
            severity: "medium".into(), category: "cors".into(), confidence: "medium".into(),
            description: format!(
                "Two unrelated synthetic origins were accepted for credentialed CORS on {}:{}{}. Review authentication and response sensitivity before treating this as an exploitable cross-origin read.",
                base.summary.host, base.summary.port, base.summary.path,
            ),
            evidence,
            remediation: "Allowlist only trusted origins for credentialed responses, and avoid exposing sensitive data cross-origin.".into(),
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
        coverage.reason = Some("two-origin credentialed reflection was not observed".into());
    }
    summary.check_coverage.push(coverage);
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::{permits_credentialed_origin, with_origin};

    #[test]
    fn origin_mutation_preserves_other_raw_request_bytes() {
        let raw = b"GET / HTTP/1.1\r\nHost: test.invalid\r\nX-Dup: one\r\nX-Dup: two\r\nX-Binary: \xff\x00\xfe\r\n\r\nbody";
        let changed = with_origin(raw, "https://probe.invalid").unwrap();
        assert_eq!(changed, b"GET / HTTP/1.1\r\nHost: test.invalid\r\nX-Dup: one\r\nX-Dup: two\r\nX-Binary: \xff\x00\xfe\r\nOrigin: https://probe.invalid\r\n\r\nbody");
        let existing =
            b"GET / HTTP/1.1\r\nHoSt: test.invalid\r\noRiGiN:\told\r\nX-Binary: \xff\r\n\r\n";
        assert_eq!(with_origin(existing, "https://probe.invalid").unwrap(), b"GET / HTTP/1.1\r\nHoSt: test.invalid\r\noRiGiN: https://probe.invalid\r\nX-Binary: \xff\r\n\r\n");
        assert!(with_origin(
            b"GET / HTTP/1.1\r\nOrigin: a\r\nOrigin: b\r\n\r\n",
            "https://probe.invalid"
        )
        .is_none());
        assert_eq!(
            with_origin(
                b"GET / HTTP/1.1\nHost: test.invalid\n\n",
                "https://probe.invalid"
            )
            .unwrap(),
            b"GET / HTTP/1.1\nHost: test.invalid\nOrigin: https://probe.invalid\n\n"
        );
    }

    #[test]
    fn credentialed_cors_requires_exact_single_origin_and_true_value() {
        let origin = "https://probe.invalid";
        let response = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://probe.invalid\r\nAccess-Control-Allow-Credentials: true\r\n\r\n";
        assert!(permits_credentialed_origin(response, origin, 200));
        assert!(!permits_credentialed_origin(
            response,
            "https://other.invalid",
            200
        ));
        assert!(!permits_credentialed_origin(b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\n\r\n", origin, 200));
        assert!(!permits_credentialed_origin(b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://probe.invalid\r\nAccess-Control-Allow-Credentials: True\r\n\r\n", origin, 200));
        assert!(!permits_credentialed_origin(b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://probe.invalid\r\nAccess-Control-Allow-Origin: https://probe.invalid\r\nAccess-Control-Allow-Credentials: true\r\n\r\n", origin, 200));
    }
}
