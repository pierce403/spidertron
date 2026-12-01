//! Bounded numeric-context Boolean SQL response differential.
//! Four predicates are required; a differential is a lead, not exploit proof.

use crate::events::NodeEvent;
use crate::pools::RequestRateGate;
use crate::scanner::{
    bounded_text_body, form_parameter_names, mutate_form_param_occurrence,
    mutate_query_param_occurrence, sql_error_signature, ActiveScanRequest, ActiveScanSummary,
};
use crate::scanner_dispatch::{ActiveProbeDispatcher, ProbeDispatch};
use crate::scanner_json::{json_number_fields, json_string_fields, mutate_json_number_to_string, mutate_json_string};
use crate::scanner_registry::{ActiveCheckCoverage, CheckCoverageStatus};
use spidertron_core::attribution::{new_id, now_ms};
use spidertron_core::http::find_header_end;
use spidertron_store::{ExchangeDetail, FindingRecord, ProjectStore};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync::broadcast;

const CHECK_ID: &str = "active.boolean_sqli_numeric";

fn numeric_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    if !(1..=24).contains(&bytes.len()) { return false; }
    let mut at = usize::from(bytes[0] == b'-');
    let integer_start = at;
    while bytes.get(at).is_some_and(u8::is_ascii_digit) { at += 1; }
    if at == integer_start { return false; }
    if bytes.get(at) == Some(&b'.') {
        at += 1;
        let fraction_start = at;
        while bytes.get(at).is_some_and(u8::is_ascii_digit) { at += 1; }
        if at == fraction_start { return false; }
    }
    if matches!(bytes.get(at), Some(b'e' | b'E')) {
        at += 1;
        if matches!(bytes.get(at), Some(b'+' | b'-')) { at += 1; }
        let exponent_start = at;
        while bytes.get(at).is_some_and(u8::is_ascii_digit) { at += 1; }
        if at == exponent_start { return false; }
    }
    at == bytes.len()
}

pub(crate) struct NumericInput {
    pub kind: &'static str,
    pub param: String,
    original: String,
    occurrence: usize,
    json_index: usize,
}

impl NumericInput {
    pub fn insertion_point(&self) -> String { format!("{}:{}", self.kind, self.param) }
    pub fn auto_content_length(&self) -> bool { self.kind != "query" }

    pub fn mutate(&self, raw: &[u8], sql_suffix: &str) -> Option<Vec<u8>> {
        let suffix = if matches!(self.kind, "query" | "form") {
            sql_suffix.replace(' ', "%20")
        } else {
            sql_suffix.to_string()
        };
        let value = format!("{}{suffix}", self.original);
        match self.kind {
            "json_number" => mutate_json_number_to_string(raw, self.json_index, &value),
            "json" => mutate_json_string(raw, self.json_index, &value),
            "form" => mutate_form_param_occurrence(raw, &self.param, self.occurrence, &value),
            _ => mutate_query_param_occurrence(raw, &self.param, self.occurrence, &value, false),
        }
    }
}

pub(crate) fn select_numeric_input(base: &ExchangeDetail, allow_state_changing: bool) -> Option<NumericInput> {
    let method = base.summary.method.as_str();
    let post_opted_in = method.eq_ignore_ascii_case("POST") && allow_state_changing;
    let is_form = post_opted_in && form_parameter_names(&base.req_raw).is_some();
    let json_fields = if post_opted_in && !is_form { json_string_fields(&base.req_raw) } else { None };
    let json_numbers = if post_opted_in && !is_form { json_number_fields(&base.req_raw) } else { None };
    let is_json = json_fields.is_some() || json_numbers.is_some();
    let chosen = if method.eq_ignore_ascii_case("GET") {
        let parts: Vec<_> = base.summary.query.split('&').take(6)
            .filter_map(|part| part.split_once('=')).collect();
        parts.iter().position(|(name, value)| !name.is_empty() && numeric_value(value))
            .map(|index| {
                let (name, value) = parts[index];
                let occurrence = parts[..index].iter().filter(|(prior, _)| *prior == name).count();
                (name.to_string(), value.to_string(), occurrence, 0, false)
            })
    } else if is_form {
        find_header_end(&base.req_raw)
            .and_then(|(_, offset, _)| base.req_raw.get(offset..))
            .and_then(|body| {
                let parts: Vec<_> = body.split(|byte| *byte == b'&').take(6)
                    .filter_map(|part| {
                        let equal = part.iter().position(|byte| *byte == b'=')?;
                        Some((std::str::from_utf8(&part[..equal]).ok()?, &part[equal + 1..]))
                    }).collect();
                parts.iter().position(|(name, value)| !name.is_empty()
                    && std::str::from_utf8(value).is_ok_and(numeric_value))
                    .map(|index| {
                        let (name, value) = parts[index];
                        let occurrence = parts[..index].iter().filter(|(prior, _)| *prior == name).count();
                        (name.to_string(), std::str::from_utf8(value).unwrap().to_string(), occurrence, 0, false)
                    })
            })
    } else if is_json {
        let string_choice = json_fields.as_ref().and_then(|fields| fields.iter().take(6).enumerate()
            .find_map(|(index, field)| {
                let value = serde_json::from_slice::<String>(&base.req_raw[field.start..field.end]).ok()?;
                numeric_value(&value).then(||
                    (field.start, (format!("{}@{}", field.pointer, field.start), value, 0, index, false)))
            }));
        let number_choice = json_numbers.as_ref().and_then(|fields| fields.iter().take(6).enumerate()
            .find_map(|(index, field)| {
                let value = std::str::from_utf8(&base.req_raw[field.start..field.end]).ok()?;
                numeric_value(value).then(||
                    (field.start, (format!("{}@{}", field.pointer, field.start), value.to_string(), 0, index, true)))
            }));
        match (string_choice, number_choice) {
            (Some(string), Some(number)) => Some(if string.0 <= number.0 { string.1 } else { number.1 }),
            (Some(string), None) => Some(string.1),
            (None, Some(number)) => Some(number.1),
            (None, None) => None,
        }
    } else { None };
    let (param, original, occurrence, json_index, json_is_number) = chosen?;
    let kind = if json_is_number { "json_number" } else if is_json { "json" }
        else if is_form { "form" } else { "query" };
    Some(NumericInput { kind, param, original, occurrence, json_index })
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

pub(crate) async fn run_numeric_boolean_check(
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
        .ok_or_else(|| "baseline exchange disappeared during numeric SQL audit".to_string())?;
    let method = base.summary.method.as_str();
    let post_opted_in = method.eq_ignore_ascii_case("POST") && req.allow_state_changing;
    let is_form = post_opted_in && form_parameter_names(&base.req_raw).is_some();
    let json_fields = if post_opted_in && !is_form { json_string_fields(&base.req_raw) }
        else { None };
    let json_numbers = if post_opted_in && !is_form { json_number_fields(&base.req_raw) }
        else { None };
    let is_json = json_fields.is_some() || json_numbers.is_some();
    let kind = if is_json { "json" } else if is_form { "form" } else { "query" };
    let mut coverage = ActiveCheckCoverage::new(CHECK_ID, &base.summary.id, kind);

    let Some(input) = select_numeric_input(&base, req.allow_state_changing) else {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "no bounded numeric GET query or opted-in validated POST string or JSON number input", false);
        return Ok(summary);
    };
    let kind = input.kind;
    let param = &input.param;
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
            "four-request numeric SQL budget unavailable", true);
        return Ok(summary);
    }

    let seed = new_id().replace('-', "");
    let first = 101 + u16::from_str_radix(&seed[..4], 16).expect("UUID hex") % 800;
    let second = 1001 + u16::from_str_radix(&seed[4..8], 16).expect("UUID hex") % 800;
    let variants = [
        ("true-1", first, first),
        ("false-1", first, first + 1),
        ("true-2", second, second),
        ("false-2", second, second + 1),
    ];
    let dispatcher = ActiveProbeDispatcher {
        store: Arc::clone(&store), events: events.clone(), request: &req,
        baseline: &base, rate_gate, cancelled,
    };
    let mut responses = Vec::with_capacity(4);
    for (label, left, right) in variants {
        let raw_request = input.mutate(&base.req_raw, &format!(" AND {left}={right}"))
            .ok_or_else(|| "recorded numeric input changed during SQL audit".to_string())?;
        let outcome = match dispatcher.send_with_content_length(raw_request, input.auto_content_length()).await? {
            ProbeDispatch::Sent(outcome) => outcome,
            ProbeDispatch::Stopped { status, reason, outcome } => {
                if let Some(outcome) = outcome {
                    summary.probes_sent += 1;
                    coverage.probe_exchange_ids.push(outcome.exchange.id);
                }
                stop_check(&mut summary, coverage, status,
                    format!("numeric SQL {label}: {reason}"), true);
                return Ok(summary);
            }
        };
        summary.probes_sent += 1;
        coverage.probe_exchange_ids.push(outcome.exchange.id.clone());
        let Some(body) = bounded_text_body(&outcome.raw_response) else {
            stop_check(&mut summary, coverage, CheckCoverageStatus::Incomplete,
                format!("numeric SQL {label} response exceeded the bounded text view"), true);
            return Ok(summary);
        };
        responses.push((outcome.exchange, body));
    }

    let comparable = responses.iter().all(|(exchange, body)| {
        exchange.status_code == Some(200)
            && exchange.content_type.eq_ignore_ascii_case(&base.summary.content_type)
            && sql_error_signature(body).is_none()
    });
    let detected = comparable
        && responses[0].1 == baseline_body && responses[2].1 == baseline_body
        && responses[1].1 == responses[3].1 && responses[1].1 != baseline_body;
    coverage.status = CheckCoverageStatus::Completed;
    if detected {
        let evidence = format!(
            "Baseline exchange #{} ({}); two numeric true predicates #{} ({}) and #{} ({}) matched it, while two false predicates #{} ({}) and #{} ({}) matched each other but differed. All five bounded responses had status 200 and matching content types. Raw responses remain in local exchanges.",
            base.summary.sequence_num, base.summary.id,
            responses[0].0.sequence_num, responses[0].0.id,
            responses[2].0.sequence_num, responses[2].0.id,
            responses[1].0.sequence_num, responses[1].0.id,
            responses[3].0.sequence_num, responses[3].0.id,
        );
        let rec = FindingRecord {
            id: new_id(), project_id: req.project_id.clone(),
            exchange_id: Some(responses[3].0.id.clone()), rule_id: CHECK_ID.into(),
            title: "Boolean numeric response differential consistent with SQL injection".into(),
            severity: "high".into(), category: "sqli".into(), confidence: "medium".into(),
            description: format!(
                "Two numeric-context SQL predicate pairs on {kind} parameter `{param}` produced stable true/false response groups at {}:{}{}. Review saved traffic and query context before treating this as confirmed SQL injection.",
                base.summary.host, base.summary.port, base.summary.path,
            ),
            evidence,
            remediation: "Use parameterized database queries and validate untrusted input.".into(),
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
        coverage.reason = Some("numeric true/false responses were not stable or comparable".into());
    }
    summary.check_coverage.push(coverage);
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_inputs_require_bounded_ascii_sql_number_lexemes() {
        for value in ["1", "0", "000123", "123456789012", "-1", "1.0", "0.25", "1e0", "1E-2", "1e+2"] {
            assert!(numeric_value(value), "{value}");
        }
        for value in ["", "-", "+1", ".5", "1.", "1e", "1e--2", "1%32", "１２", "1234567890123456789012345"] {
            assert!(!numeric_value(value));
        }
    }
}
