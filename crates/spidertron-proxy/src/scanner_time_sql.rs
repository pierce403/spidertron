//! Bounded PostgreSQL numeric and string-context time differentials.
//! Timing is a lead only: scheduling, middleware, or application logic may delay a response.

use crate::events::NodeEvent;
use crate::pools::RequestRateGate;
use crate::scanner::{bounded_text_body, form_parameter_names, mutate_form_param_occurrence, mutate_query_param_occurrence, sql_error_signature, ActiveScanRequest, ActiveScanSummary};
use crate::scanner_dispatch::{ActiveProbeDispatcher, ProbeDispatch};
use crate::scanner_json::{json_string_fields, mutate_json_string};
use crate::scanner_numeric_sql::{select_numeric_input, NumericInput};
use crate::scanner_registry::{ActiveCheckCoverage, CheckCoverageStatus};
use spidertron_core::attribution::{new_id, now_ms};
use spidertron_core::http::find_header_end;
use spidertron_store::{ExchangeDetail, FindingRecord, ProjectStore};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync::broadcast;

const NUMERIC_CHECK_ID: &str = "active.pg_time_sqli_numeric";
const STRING_CHECK_ID: &str = "active.pg_time_sqli_string";
const DELAY_MS: i64 = 900;
const MIN_SEPARATION_MS: i64 = 600;
const MAX_GROUP_SPREAD_MS: i64 = 400;

struct StringInput {
    kind: &'static str,
    param: String,
    original: String,
    occurrence: usize,
    json_index: usize,
}

impl StringInput {
    fn mutate(&self, raw: &[u8], suffix: &str) -> Option<Vec<u8>> {
        let value = if self.kind == "json" {
            format!("{}{suffix}", self.original)
        } else {
            format!("{}{}", self.original, suffix.replace(' ', "%20").replace('\'', "%27"))
        };
        match self.kind {
            "json" => mutate_json_string(raw, self.json_index, &value),
            "form" => mutate_form_param_occurrence(raw, &self.param, self.occurrence, &value),
            _ => mutate_query_param_occurrence(raw, &self.param, self.occurrence, &value, false),
        }
    }
}

fn bounded_string(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256
}

fn select_string_input(base: &ExchangeDetail, allow_state_changing: bool) -> Option<StringInput> {
    let method = base.summary.method.as_str();
    let post_opted_in = method.eq_ignore_ascii_case("POST") && allow_state_changing;
    let is_form = post_opted_in && form_parameter_names(&base.req_raw).is_some();
    if method.eq_ignore_ascii_case("GET") {
        let parts: Vec<_> = base.summary.query.split('&').take(6)
            .filter_map(|part| part.split_once('=')).collect();
        let index = parts.iter().position(|(name, value)| !name.is_empty() && bounded_string(value))?;
        let (name, value) = parts[index];
        let occurrence = parts[..index].iter().filter(|(prior, _)| *prior == name).count();
        return Some(StringInput { kind: "query", param: name.into(), original: value.into(), occurrence, json_index: 0 });
    }
    if is_form {
        let (_, offset, _) = find_header_end(&base.req_raw)?;
        let body = base.req_raw.get(offset..)?;
        let parts: Vec<_> = body.split(|byte| *byte == b'&').take(6)
            .filter_map(|part| {
                let equal = part.iter().position(|byte| *byte == b'=')?;
                Some((std::str::from_utf8(&part[..equal]).ok()?, std::str::from_utf8(&part[equal + 1..]).ok()?))
            }).collect();
        let index = parts.iter().position(|(name, value)| !name.is_empty() && bounded_string(value))?;
        let (name, value) = parts[index];
        let occurrence = parts[..index].iter().filter(|(prior, _)| *prior == name).count();
        return Some(StringInput { kind: "form", param: name.into(), original: value.into(), occurrence, json_index: 0 });
    }
    if !post_opted_in { return None; }
    json_string_fields(&base.req_raw)?.iter().take(6).enumerate().find_map(|(index, field)| {
        let value = serde_json::from_slice::<String>(&base.req_raw[field.start..field.end]).ok()?;
        bounded_string(&value).then(|| StringInput {
            kind: "json", param: format!("{}@{}", field.pointer, field.start),
            original: value, occurrence: 0, json_index: index,
        })
    })
}

enum TimingInput { Numeric(NumericInput), String(StringInput) }

impl TimingInput {
    fn insertion_point(&self) -> String {
        match self { Self::Numeric(input) => input.insertion_point(),
            Self::String(input) => format!("{}:{}", input.kind, input.param) }
    }
    fn kind(&self) -> &str {
        match self { Self::Numeric(input) => input.kind, Self::String(input) => input.kind }
    }
    fn param(&self) -> &str {
        match self { Self::Numeric(input) => &input.param, Self::String(input) => &input.param }
    }
    fn auto_content_length(&self) -> bool { self.kind() != "query" }
    fn mutate(&self, raw: &[u8], seconds: &str, marker: u16) -> Option<Vec<u8>> {
        match self {
            Self::Numeric(input) => input.mutate(raw, &format!(" AND (SELECT 1 FROM pg_sleep({seconds}))=1 AND {marker}={marker}")),
            Self::String(input) => input.mutate(raw, &format!("' AND (SELECT 1 FROM pg_sleep({seconds}))=1 AND '{marker}'='{marker}")),
        }
    }
}

fn stop_check(
    summary: &mut ActiveScanSummary,
    check_id: &str,
    mut coverage: ActiveCheckCoverage,
    status: CheckCoverageStatus,
    reason: impl Into<String>,
    incomplete: bool,
) {
    let reason = reason.into();
    coverage.status = status;
    coverage.reason = Some(reason.clone());
    summary.skipped_checks.push(format!("{check_id}: {reason}"));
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
    let (input, check_id) = if let Some(input) = select_numeric_input(&base, req.allow_state_changing) {
        stop_check(&mut summary, STRING_CHECK_ID,
            ActiveCheckCoverage::new(STRING_CHECK_ID, &base.summary.id, "query_or_opted_in_post_string_value"),
            CheckCoverageStatus::Skipped, "numeric timing input takes the four-probe per-item budget", false);
        (TimingInput::Numeric(input), NUMERIC_CHECK_ID)
    } else {
        stop_check(&mut summary, NUMERIC_CHECK_ID,
            ActiveCheckCoverage::new(NUMERIC_CHECK_ID, &base.summary.id, "query_or_opted_in_post_numeric_value"),
            CheckCoverageStatus::Skipped,
            "no bounded numeric GET query or opted-in validated POST string or JSON number input", false);
        let Some(input) = select_string_input(&base, req.allow_state_changing) else {
            stop_check(&mut summary, STRING_CHECK_ID,
                ActiveCheckCoverage::new(STRING_CHECK_ID, &base.summary.id, "query_or_opted_in_post_string_value"),
                CheckCoverageStatus::Skipped, "no bounded string GET query or opted-in validated POST form or JSON string input", false);
            return Ok(summary);
        };
        (TimingInput::String(input), STRING_CHECK_ID)
    };
    let mut coverage = ActiveCheckCoverage::new(check_id, &base.summary.id, input.kind());
    coverage.insertion_point = input.insertion_point();
    if base.summary.status_code != Some(200) {
        stop_check(&mut summary, check_id, coverage, CheckCoverageStatus::Skipped,
            "baseline is not a successful response", false);
        return Ok(summary);
    }
    let Some(baseline_body) = bounded_text_body(&base.resp_raw) else {
        stop_check(&mut summary, check_id, coverage, CheckCoverageStatus::Skipped,
            "baseline has no bounded text response", false);
        return Ok(summary);
    };
    if baseline_body.is_empty() || sql_error_signature(&baseline_body).is_some() {
        stop_check(&mut summary, check_id, coverage, CheckCoverageStatus::Skipped,
            "baseline is empty or already contains a SQL error", false);
        return Ok(summary);
    }
    if max_probes.saturating_sub(summary.probes_sent) < 4 {
        stop_check(&mut summary, check_id, coverage, CheckCoverageStatus::Skipped,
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
        let raw_request = input.mutate(&base.req_raw, seconds, marker)
            .ok_or_else(|| "recorded input changed during PostgreSQL timing audit".to_string())?;
        let outcome = match dispatcher.send_with_content_length(raw_request, input.auto_content_length()).await? {
            ProbeDispatch::Sent(outcome) => outcome,
            ProbeDispatch::Stopped { status, reason, outcome } => {
                if let Some(outcome) = outcome {
                    summary.probes_sent += 1;
                    coverage.probe_exchange_ids.push(outcome.exchange.id);
                }
                stop_check(&mut summary, check_id, coverage, status,
                    format!("PostgreSQL timing {label}: {reason}"), true);
                return Ok(summary);
            }
        };
        summary.probes_sent += 1;
        coverage.probe_exchange_ids.push(outcome.exchange.id.clone());
        let Some(body) = bounded_text_body(&outcome.raw_response) else {
            stop_check(&mut summary, check_id, coverage, CheckCoverageStatus::Incomplete,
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
            exchange_id: Some(responses[3].0.id.clone()), rule_id: check_id.into(),
            title: "PostgreSQL timing differential consistent with SQL injection".into(),
            severity: "high".into(), category: "sqli".into(), confidence: "medium".into(),
            description: format!("Two PostgreSQL pg_sleep probes on {} input `{}` delayed matching responses relative to bracketed controls. This is a timing lead, not proof of database execution or data access.", input.kind(), input.param()),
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
