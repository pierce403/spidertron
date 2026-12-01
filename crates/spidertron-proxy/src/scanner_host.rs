//! Bounded Host and X-Forwarded-Host redirect influence checks. Destinations are never followed.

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

const CHECK_ID: &str = "active.host_header_redirect_influence";
const FORWARDED_CHECK_ID: &str = "active.forwarded_host_redirect_influence";

#[derive(Clone, Copy)]
enum HeaderKind { Host, ForwardedHost }

impl HeaderKind {
    fn check_id(self) -> &'static str {
        match self { Self::Host => CHECK_ID, Self::ForwardedHost => FORWARDED_CHECK_ID }
    }
    fn name(self) -> &'static str {
        match self { Self::Host => "Host", Self::ForwardedHost => "X-Forwarded-Host" }
    }
    fn mutate(self, raw: &[u8], host: &str) -> Option<Vec<u8>> {
        match self { Self::Host => with_host(raw, host),
            Self::ForwardedHost => with_forwarded_host(raw, host) }
    }
}

fn with_host(raw: &[u8], host: &str) -> Option<Vec<u8>> {
    let (header_end, _, _) = find_header_end(raw)?;
    let first_line = split_raw_lines(&raw[..header_end]).first()?.0;
    if !first_line.ends_with(b" HTTP/1.1") && !first_line.ends_with(b" HTTP/1.0") {
        return None;
    }
    let mut offset = 0;
    let mut span = None;
    for (line, eol) in split_raw_lines(&raw[..header_end]) {
        if line.first().is_some_and(|byte| matches!(byte, b' ' | b'\t')) {
            return None;
        }
        if let Some(colon) = line.iter().position(|byte| *byte == b':') {
            let name = &line[..colon];
            if name.trim_ascii().eq_ignore_ascii_case(b"host") {
                if name != name.trim_ascii() || span.is_some() { return None; }
                span = Some((offset + colon + 1, offset + line.len()));
            }
        } else if line.eq_ignore_ascii_case(b"host") {
            return None;
        }
        offset += line.len() + eol.len();
    }
    let (start, end) = span?;
    if raw[start..end].iter().all(u8::is_ascii_whitespace) { return None; }
    let mut out = Vec::with_capacity(raw.len() + host.len());
    out.extend_from_slice(&raw[..start]);
    out.extend_from_slice(b" ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&raw[end..]);
    Some(out)
}

fn with_forwarded_host(raw: &[u8], host: &str) -> Option<Vec<u8>> {
    // Require a valid, singular original Host even though this probe changes
    // only X-Forwarded-Host. The connection target remains the scoped origin.
    with_host(raw, host)?;
    let (header_end, _, line_sep) = find_header_end(raw)?;
    let mut offset = 0;
    let mut span = None;
    for (line, eol) in split_raw_lines(&raw[..header_end]) {
        if line.first().is_some_and(|byte| matches!(byte, b' ' | b'\t')) { return None; }
        if let Some(colon) = line.iter().position(|byte| *byte == b':') {
            let name = &line[..colon];
            if name.trim_ascii().eq_ignore_ascii_case(b"x-forwarded-host") {
                if name != name.trim_ascii() || span.is_some() { return None; }
                span = Some((offset + colon + 1, offset + line.len()));
            }
        } else if line.eq_ignore_ascii_case(b"x-forwarded-host") { return None; }
        offset += line.len() + eol.len();
    }
    let mut out = Vec::with_capacity(raw.len() + host.len() + 24);
    if let Some((start, end)) = span {
        out.extend_from_slice(&raw[..start]);
        out.extend_from_slice(b" ");
        out.extend_from_slice(host.as_bytes());
        out.extend_from_slice(&raw[end..]);
    } else {
        out.extend_from_slice(&raw[..header_end]);
        out.extend_from_slice(line_sep);
        out.extend_from_slice(b"X-Forwarded-Host: ");
        out.extend_from_slice(host.as_bytes());
        out.extend_from_slice(&raw[header_end..]);
    }
    Some(out)
}

fn redirected_to_host(raw: &[u8], host: &str) -> bool {
    let Ok(response) = parse_raw_response(raw) else { return false; };
    if !crate::scanner_redirect::is_redirect_status(response.status_code) { return false; }
    let mut location = None;
    for header in &response.headers {
        if header.name.eq_ignore_ascii_case("location")
            && location.replace(header.value.trim()).is_some() {
            return false;
        }
    }
    let Some(location) = location else { return false; };
    ["http://", "https://"].iter().any(|scheme|
        location.starts_with(&format!("{scheme}{host}/")))
}

fn stop_check(summary: &mut ActiveScanSummary, kind: HeaderKind, mut coverage: ActiveCheckCoverage,
    status: CheckCoverageStatus, reason: impl Into<String>, incomplete: bool) {
    let reason = reason.into();
    coverage.status = status;
    coverage.reason = Some(reason.clone());
    summary.skipped_checks.push(format!("{}: {reason}", kind.check_id()));
    summary.incomplete |= incomplete;
    summary.check_coverage.push(coverage);
}

pub(crate) async fn run_host_redirect_check(
    store: Arc<dyn ProjectStore>, events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest, max_probes: usize, rate_gate: Option<&RequestRateGate>,
    cancelled: Option<&AtomicBool>, summary: ActiveScanSummary,
) -> Result<ActiveScanSummary, String> {
    run_header_redirect_check(store, events, req, max_probes, rate_gate, cancelled,
        summary, HeaderKind::Host).await
}

pub(crate) async fn run_forwarded_host_redirect_check(
    store: Arc<dyn ProjectStore>, events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest, max_probes: usize, rate_gate: Option<&RequestRateGate>,
    cancelled: Option<&AtomicBool>, summary: ActiveScanSummary,
) -> Result<ActiveScanSummary, String> {
    run_header_redirect_check(store, events, req, max_probes, rate_gate, cancelled,
        summary, HeaderKind::ForwardedHost).await
}

async fn run_header_redirect_check(
    store: Arc<dyn ProjectStore>, events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest, max_probes: usize, rate_gate: Option<&RequestRateGate>,
    cancelled: Option<&AtomicBool>, mut summary: ActiveScanSummary, kind: HeaderKind,
) -> Result<ActiveScanSummary, String> {
    let base = store.get_exchange(&req.project_id, &req.exchange_id)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "baseline exchange disappeared during Host audit".to_string())?;
    let mut coverage = ActiveCheckCoverage::new(kind.check_id(), &base.summary.id, &format!("header:{}", kind.name()));
    coverage.insertion_point = format!("header:{}", kind.name());
    if !base.summary.method.eq_ignore_ascii_case("GET") || base.summary.status_code != Some(200) {
        stop_check(&mut summary, kind, coverage, CheckCoverageStatus::Skipped,
            "baseline is not a successful GET response", false);
        return Ok(summary);
    }
    let hosts = [
        format!("spdr-{}.invalid:{}", new_id(), base.summary.port),
        format!("spdr-{}.invalid:{}", new_id(), base.summary.port),
    ];
    let Some(first) = kind.mutate(&base.req_raw, &hosts[0]) else {
        stop_check(&mut summary, kind, coverage, CheckCoverageStatus::Skipped,
            format!("request lacks one unambiguous {} header or original Host", kind.name()), false);
        return Ok(summary);
    };
    let Some(second) = kind.mutate(&base.req_raw, &hosts[1]) else {
        stop_check(&mut summary, kind, coverage, CheckCoverageStatus::Skipped,
            format!("request lacks one unambiguous {} header or original Host", kind.name()), false);
        return Ok(summary);
    };
    if max_probes.saturating_sub(summary.probes_sent) < 2 {
        stop_check(&mut summary, kind, coverage, CheckCoverageStatus::Skipped,
            format!("two-request {} budget unavailable", kind.name()), true);
        return Ok(summary);
    }
    let dispatcher = ActiveProbeDispatcher {
        store: Arc::clone(&store), events: events.clone(), request: &req,
        baseline: &base, rate_gate, cancelled,
    };
    let mut responses = Vec::with_capacity(2);
    for (host, raw_request) in hosts.iter().zip([first, second]) {
        let outcome = match dispatcher.send(raw_request).await? {
            ProbeDispatch::Sent(outcome) => outcome,
            ProbeDispatch::Stopped { status, reason, outcome } => {
                if let Some(outcome) = outcome {
                    summary.probes_sent += 1;
                    coverage.probe_exchange_ids.push(outcome.exchange.id);
                }
                stop_check(&mut summary, kind, coverage, status, reason, true);
                return Ok(summary);
            }
        };
        summary.probes_sent += 1;
        coverage.probe_exchange_ids.push(outcome.exchange.id.clone());
        responses.push((outcome.exchange, redirected_to_host(&outcome.raw_response, host)));
    }
    coverage.status = CheckCoverageStatus::Completed;
    if responses.iter().all(|(_, matched)| *matched) {
        let rec = FindingRecord {
            id: new_id(), project_id: req.project_id.clone(),
            exchange_id: Some(responses[1].0.id.clone()), rule_id: kind.check_id().into(),
            title: format!("{} header influences absolute redirects", kind.name()),
            severity: "medium".into(), category: "host_header".into(),
            confidence: "medium".into(),
            description: format!("Two unrelated synthetic {} values each controlled an absolute redirect Location. This is a routing/redirect influence lead; cache poisoning, reset-link abuse, and attacker reachability were not confirmed.", kind.name()),
            evidence: format!("Baseline exchange {}; {} probe exchanges {} and {} returned distinct matching absolute redirect authorities. Marker hosts and response bodies omitted; exact bytes remain in local exchanges.",
                base.summary.id, kind.name(), responses[0].0.id, responses[1].0.id),
            remediation: "Validate incoming Host and trusted proxy headers against configured application hosts; construct absolute redirects from a canonical origin.".into(),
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
        coverage.reason = Some(format!("two distinct {} values did not control matching absolute redirects", kind.name()));
    }
    summary.check_coverage.push(coverage);
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::{redirected_to_host, with_forwarded_host, with_host};

    #[test]
    fn host_mutation_rejects_ambiguity_and_keeps_other_bytes() {
        let raw = b"GET /x HTTP/1.1\r\nhOsT: example.org\r\nX-Dup: one\r\nX-Dup: two\r\n\r\n";
        let changed = with_host(raw, "spdr.invalid:8080").unwrap();
        assert_eq!(changed, b"GET /x HTTP/1.1\r\nhOsT: spdr.invalid:8080\r\nX-Dup: one\r\nX-Dup: two\r\n\r\n");
        assert!(with_host(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", "x.invalid").is_none());
        assert!(with_host(b"GET / HTTP/1.1\r\nHost : a\r\n\r\n", "x.invalid").is_none());
        assert!(with_host(b"GET / HTTP/2\r\nHost: a\r\n\r\n", "x.invalid").is_none());
    }

    #[test]
    fn redirect_requires_one_exact_marked_authority() {
        let host = "spdr.invalid:8080";
        assert!(redirected_to_host(b"HTTP/1.1 302 Found\r\nLocation: https://spdr.invalid:8080/login\r\n\r\n", host));
        for raw in [
            b"HTTP/1.1 200 OK\r\nLocation: https://spdr.invalid:8080/login\r\n\r\n".as_slice(),
            b"HTTP/1.1 302 Found\r\nLocation: https://spdr.invalid:8080.evil.invalid/login\r\n\r\n",
            b"HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n",
            b"HTTP/1.1 302 Found\r\nLocation: https://spdr.invalid:8080/login\r\nLocation: https://spdr.invalid:8080/login\r\n\r\n",
        ] {
            assert!(!redirected_to_host(raw, host));
        }
    }

    #[test]
    fn forwarded_host_mutation_preserves_original_host_and_rejects_duplicates() {
        let raw = b"GET /x HTTP/1.1\r\nHost: original.example\r\nX-Dup: one\r\nX-Dup: two\r\n\r\n";
        let changed = with_forwarded_host(raw, "spdr.invalid:8080").unwrap();
        assert_eq!(changed, b"GET /x HTTP/1.1\r\nHost: original.example\r\nX-Dup: one\r\nX-Dup: two\r\nX-Forwarded-Host: spdr.invalid:8080\r\n\r\n");
        let existing = b"GET /x HTTP/1.1\r\nHost: original.example\r\nx-forwarded-host: old.invalid\r\n\r\n";
        assert_eq!(with_forwarded_host(existing, "spdr.invalid:8080").unwrap(),
            b"GET /x HTTP/1.1\r\nHost: original.example\r\nx-forwarded-host: spdr.invalid:8080\r\n\r\n");
        assert!(with_forwarded_host(b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-Host: a\r\nX-Forwarded-Host: b\r\n\r\n", "x.invalid").is_none());
        assert!(with_forwarded_host(b"GET / HTTP/1.1\r\nX-Forwarded-Host: a\r\n\r\n", "x.invalid").is_none());
    }
}
