//! Bounded raw-response signal for `{{ arithmetic }}` template evaluation.
//! This does not identify an engine or establish code execution.

use crate::events::NodeEvent;
use crate::pools::RequestRateGate;
use crate::scanner::{
    bounded_text_body, form_parameter_names, mutate_form_param, mutate_query_param,
    ActiveScanRequest, ActiveScanSummary,
};
use crate::scanner_dispatch::{ActiveProbeDispatcher, ProbeDispatch};
use crate::scanner_json::{json_string_fields, mutate_json_string};
use crate::scanner_registry::{ActiveCheckCoverage, CheckCoverageStatus};
use spidertron_core::attribution::{new_id, now_ms};
use spidertron_store::{FindingRecord, ProjectStore};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync::broadcast;

const CHECK_ID: &str = "active.template_arithmetic_expression";

struct ArithmeticProbe {
    payload: String,
    raw_payload: String,
    rendered: String,
    expression: String,
}

fn arithmetic_probe() -> ArithmeticProbe {
    let id = new_id().replace('-', "");
    let left = 101 + u16::from_str_radix(&id[..4], 16).expect("UUID hex") % 700;
    let right = 101 + u16::from_str_radix(&id[4..8], 16).expect("UUID hex") % 700;
    let prefix = format!("spdr{}a", &id[..12]);
    let suffix = format!("bspdr{}", &id[12..24]);
    let expression = format!("{{{{{left}*{right}}}}}");
    ArithmeticProbe {
        payload: format!("{prefix}%7B%7B{left}%2A{right}%7D%7D{suffix}"),
        raw_payload: format!("{prefix}{expression}{suffix}"),
        rendered: format!("{prefix}{}{suffix}", u32::from(left) * u32::from(right)),
        expression,
    }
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

pub(crate) async fn run_template_arithmetic_check(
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
    let method = base.summary.method.as_str();
    let post_opted_in = method.eq_ignore_ascii_case("POST") && req.allow_state_changing;
    let form_names = post_opted_in.then(|| form_parameter_names(&base.req_raw)).flatten();
    let json_fields = if post_opted_in && form_names.is_none() {
        json_string_fields(&base.req_raw)
    } else { None };
    let is_post_form = form_names.is_some();
    let is_post_json = json_fields.is_some();
    let insertion_kind = if is_post_json { "json" }
        else if is_post_form { "form" } else { "query" };
    let mut coverage = ActiveCheckCoverage::new(CHECK_ID, &base.summary.id, insertion_kind);
    let param = if method.eq_ignore_ascii_case("GET") {
        base.summary
            .query
            .split('&')
            .take(6)
            .filter_map(|part| part.split_once('='))
            .find(|(name, value)| !name.is_empty() && !value.is_empty())
            .map(|(name, _)| name.to_string())
    } else if is_post_form {
        spidertron_core::http::find_header_end(&base.req_raw)
            .and_then(|(_, offset, _)| base.req_raw.get(offset..))
            .and_then(|body| {
                body.split(|byte| *byte == b'&')
                    .take(6)
                    .filter_map(|part| {
                        let equals = part.iter().position(|byte| *byte == b'=')?;
                        Some((
                            std::str::from_utf8(&part[..equals]).ok()?,
                            &part[equals + 1..],
                        ))
                    })
                    .find(|(name, value)| {
                        !value.is_empty()
                            && form_names
                                .as_ref()
                                .is_some_and(|names| names.iter().any(|item| item == name))
                    })
                    .map(|(name, _)| name.to_string())
            })
    } else if is_post_json {
        json_fields.as_ref().and_then(|fields| fields.first())
            .map(|field| format!("{}@{}", field.pointer, field.start))
    } else {
        None
    };
    let Some(param) = param else {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            if is_post_form {
                "no valued validated form parameter"
            } else if post_opted_in {
                "no valued validated form or JSON string parameter"
            } else {
                "no valued query parameter or opted-in POST input"
            },
            false,
        );
        return Ok(summary);
    };
    coverage.insertion_point = format!("{insertion_kind}:{param}");
    let Some(baseline_body) = bounded_text_body(&base.resp_raw) else {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "baseline has no bounded text response",
            false,
        );
        return Ok(summary);
    };
    if !(method.eq_ignore_ascii_case("GET") || is_post_form || is_post_json)
        || base.summary.status_code != Some(200)
    {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "baseline is not a successful GET or opted-in form/JSON POST response",
            false,
        );
        return Ok(summary);
    }
    if max_probes.saturating_sub(summary.probes_sent) < 2 {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "two-request template expression budget unavailable",
            true,
        );
        return Ok(summary);
    }

    let probes = [arithmetic_probe(), arithmetic_probe()];
    let dispatcher = ActiveProbeDispatcher {
        store: Arc::clone(&store),
        events: events.clone(),
        request: &req,
        baseline: &base,
        rate_gate,
        cancelled,
    };
    let mut responses = Vec::with_capacity(2);
    for (index, probe) in probes.iter().enumerate() {
        let raw_request = if is_post_json {
            mutate_json_string(&base.req_raw, 0, &probe.raw_payload)
                .ok_or_else(|| "recorded JSON POST changed during template audit".to_string())?
        } else if is_post_form {
            mutate_form_param(&base.req_raw, &param, &probe.payload)
                .ok_or_else(|| "recorded POST form changed during template audit".to_string())?
        } else {
            mutate_query_param(&base.req_raw, &param, &probe.payload)
        };
        let outcome = match dispatcher
            .send_with_content_length(raw_request, is_post_form || is_post_json)
            .await?
        {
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
                stop_check(
                    &mut summary,
                    coverage,
                    status,
                    format!("expression {}: {reason}", index + 1),
                    true,
                );
                return Ok(summary);
            }
        };
        summary.probes_sent += 1;
        coverage
            .probe_exchange_ids
            .push(outcome.exchange.id.clone());
        let Some(body) = bounded_text_body(&outcome.raw_response) else {
            stop_check(
                &mut summary,
                coverage,
                CheckCoverageStatus::Incomplete,
                format!(
                    "expression {} response exceeded the bounded text view",
                    index + 1
                ),
                true,
            );
            return Ok(summary);
        };
        responses.push((outcome.exchange, body));
    }

    let comparable = responses.iter().all(|(exchange, _)| {
        exchange.status_code == Some(200)
            && exchange
                .content_type
                .eq_ignore_ascii_case(&base.summary.content_type)
    });
    let evaluated = comparable
        && probes.iter().zip(&responses).all(|(probe, (_, body))| {
            body.contains(&probe.rendered)
                && !body.contains(&probe.expression)
                && !body.contains(&probe.payload)
                && !body.contains(&probe.raw_payload)
                && !baseline_body.contains(&probe.rendered)
        })
        && !responses[0].1.contains(&probes[1].rendered)
        && !responses[1].1.contains(&probes[0].rendered);
    coverage.status = CheckCoverageStatus::Completed;
    if evaluated {
        let evidence = format!(
            "Baseline exchange #{} ({}); distinct arithmetic expressions rendered their respective marked products only in raw responses to probes #{} ({}) and #{} ({}), with status 200 and matching content types. Literal expressions were absent. Response bodies remain in local exchanges.",
            base.summary.sequence_num, base.summary.id,
            responses[0].0.sequence_num, responses[0].0.id,
            responses[1].0.sequence_num, responses[1].0.id,
        );
        let rec = FindingRecord {
            id: new_id(), project_id: req.project_id.clone(),
            exchange_id: Some(responses[1].0.id.clone()), rule_id: CHECK_ID.into(),
            title: "Server response evaluated template-like arithmetic expressions".into(),
            severity: "high".into(), category: "template_injection".into(), confidence: "medium".into(),
            description: format!(
                "Two distinct marked arithmetic expressions in {insertion_kind} parameter `{param}` rendered their products at {}:{}{}. Review the saved responses and server template context; this is a signal, not confirmed code execution.",
                base.summary.host, base.summary.port, base.summary.path,
            ),
            evidence,
            remediation: "Keep untrusted input as data when rendering templates; do not compile it as template source.".into(),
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
        coverage.reason = Some(
            "paired marked arithmetic results were not observed in comparable raw responses".into(),
        );
    }
    summary.check_coverage.push(coverage);
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::arithmetic_probe;

    #[test]
    fn probes_are_distinct_and_url_encoded() {
        let first = arithmetic_probe();
        let second = arithmetic_probe();
        assert_ne!(first.payload, second.payload);
        assert!(first.payload.contains("%7B%7B"));
        assert!(first.payload.contains("%2A"));
        assert!(!first.rendered.contains("{{"));
        assert!(first.raw_payload.contains(&first.expression));
    }
}
