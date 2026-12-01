//! Bounded POSIX shell arithmetic output signal on command-like inputs.
//! This is an execution lead, not proof of a particular shell or exploit path.

use crate::events::NodeEvent;
use crate::pools::RequestRateGate;
use crate::scanner::{
    bounded_text_body, form_parameter_names, mutate_form_param_occurrence,
    mutate_query_param_occurrence, ActiveScanRequest, ActiveScanSummary,
};
use crate::scanner_dispatch::{ActiveProbeDispatcher, ProbeDispatch};
use crate::scanner_json::{json_string_fields, mutate_json_string};
use crate::scanner_registry::{ActiveCheckCoverage, CheckCoverageStatus};
use spidertron_core::attribution::{new_id, now_ms};
use spidertron_core::http::find_header_end;
use spidertron_store::{FindingRecord, ProjectStore};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync::broadcast;

const CHECK_ID: &str = "active.posix_shell_arithmetic_output";

fn command_like(name: &str) -> bool {
    matches!(name.to_ascii_lowercase().as_str(),
        "cmd" | "command" | "exec" | "shell" | "ping" | "host" | "ip" | "address")
}

struct ShellProbe {
    encoded_suffix: String,
    raw_suffix: String,
    rendered: String,
    expression: String,
}

fn shell_probe() -> ShellProbe {
    let id = new_id().replace('-', "");
    let left = 101 + u16::from_str_radix(&id[..4], 16).expect("UUID hex") % 700;
    let right = 101 + u16::from_str_radix(&id[4..8], 16).expect("UUID hex") % 700;
    let prefix = format!("spdr{}a", &id[..12]);
    let suffix = format!("bspdr{}", &id[12..24]);
    let expression = format!("$(({left}*{right}))");
    ShellProbe {
        encoded_suffix: format!("%3Bprintf%20{prefix}%24%28%28{left}%2A{right}%29%29{suffix}"),
        raw_suffix: format!(";printf {prefix}{expression}{suffix}"),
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

pub(crate) async fn run_shell_arithmetic_check(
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
        .ok_or_else(|| "baseline exchange disappeared during audit".to_string())?;
    let method = base.summary.method.as_str();
    let post_opted_in = method.eq_ignore_ascii_case("POST") && req.allow_state_changing;
    let is_form = post_opted_in && form_parameter_names(&base.req_raw).is_some();
    let json_fields = if post_opted_in && !is_form { json_string_fields(&base.req_raw) }
        else { None };
    let is_json = json_fields.is_some();
    let kind = if is_json { "json" } else if is_form { "form" } else { "query" };
    let mut coverage = ActiveCheckCoverage::new(CHECK_ID, &base.summary.id, kind);

    // Carry the exact original value and occurrence so a duplicate name with
    // an empty first value does not redirect the probe to the wrong field.
    let chosen = if method.eq_ignore_ascii_case("GET") {
        let parts: Vec<_> = base.summary.query.split('&').take(6)
            .filter_map(|part| part.split_once('=')).collect();
        parts.iter().position(|(name, value)| command_like(name) && !value.is_empty())
            .map(|index| {
                let (name, value) = parts[index];
                let occurrence = parts[..index].iter().filter(|(prior, _)| *prior == name).count();
                (name.to_string(), value.to_string(), occurrence, 0)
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
                parts.iter().position(|(name, value)| command_like(name) && !value.is_empty()
                    && std::str::from_utf8(value).is_ok()).map(|index| {
                    let (name, value) = parts[index];
                    let occurrence = parts[..index].iter().filter(|(prior, _)| *prior == name).count();
                    (name.to_string(), std::str::from_utf8(value).unwrap().to_string(), occurrence, 0)
                })
            })
    } else if is_json {
        json_fields.as_ref().and_then(|fields| fields.iter().take(6).enumerate()
            .find(|(_, field)| field.pointer.rsplit('/').next().is_some_and(command_like))
            .and_then(|(index, field)| {
                let original = serde_json::from_slice::<String>(&base.req_raw[field.start..field.end]).ok()?;
                Some((format!("{}@{}", field.pointer, field.start), original, 0, index))
            }))
    } else { None };
    let Some((param, original, occurrence, json_index)) = chosen else {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "no valued command-like GET query or opted-in validated POST string input", false);
        return Ok(summary);
    };
    coverage.insertion_point = format!("{kind}:{param}");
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
    if max_probes.saturating_sub(summary.probes_sent) < 2 {
        stop_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "two-request shell arithmetic budget unavailable", true);
        return Ok(summary);
    }

    let probes = [shell_probe(), shell_probe()];
    let dispatcher = ActiveProbeDispatcher {
        store: Arc::clone(&store), events: events.clone(), request: &req,
        baseline: &base, rate_gate, cancelled,
    };
    let mut responses = Vec::with_capacity(2);
    for (index, probe) in probes.iter().enumerate() {
        let payload = format!("{original}{}",
            if is_json { &probe.raw_suffix } else { &probe.encoded_suffix });
        let raw_request = if is_json {
            mutate_json_string(&base.req_raw, json_index, &payload)
                .ok_or_else(|| "recorded JSON POST changed during shell audit".to_string())?
        } else if is_form {
            mutate_form_param_occurrence(&base.req_raw, &param, occurrence, &payload)
                .ok_or_else(|| "recorded form POST changed during shell audit".to_string())?
        } else {
            mutate_query_param_occurrence(&base.req_raw, &param, occurrence, &payload, false)
                .ok_or_else(|| "recorded GET query changed during shell audit".to_string())?
        };
        let outcome = match dispatcher.send_with_content_length(raw_request, is_form || is_json).await? {
            ProbeDispatch::Sent(outcome) => outcome,
            ProbeDispatch::Stopped { status, reason, outcome } => {
                if let Some(outcome) = outcome {
                    summary.probes_sent += 1;
                    coverage.probe_exchange_ids.push(outcome.exchange.id);
                }
                stop_check(&mut summary, coverage, status,
                    format!("shell probe {}: {reason}", index + 1), true);
                return Ok(summary);
            }
        };
        summary.probes_sent += 1;
        coverage.probe_exchange_ids.push(outcome.exchange.id.clone());
        let Some(body) = bounded_text_body(&outcome.raw_response) else {
            stop_check(&mut summary, coverage, CheckCoverageStatus::Incomplete,
                format!("shell probe {} response exceeded the bounded text view", index + 1), true);
            return Ok(summary);
        };
        responses.push((outcome.exchange, body));
    }

    let comparable = responses.iter().all(|(exchange, _)| {
        exchange.status_code == Some(200)
            && exchange.content_type.eq_ignore_ascii_case(&base.summary.content_type)
    });
    let evaluated = comparable && probes.iter().zip(&responses).all(|(probe, (_, body))| {
        body.contains(&probe.rendered)
            && !body.contains(&probe.expression)
            && !body.contains(&probe.raw_suffix)
            && !body.contains(&probe.encoded_suffix)
            && !baseline_body.contains(&probe.rendered)
    }) && !responses[0].1.contains(&probes[1].rendered)
        && !responses[1].1.contains(&probes[0].rendered);
    coverage.status = CheckCoverageStatus::Completed;
    if evaluated {
        let evidence = format!(
            "Baseline exchange #{} ({}); two distinct POSIX shell arithmetic probes rendered their own marked products only in raw responses #{} ({}) and #{} ({}). Both responses had status 200 and matching content types; literal payloads were absent. Raw responses remain in local exchanges.",
            base.summary.sequence_num, base.summary.id,
            responses[0].0.sequence_num, responses[0].0.id,
            responses[1].0.sequence_num, responses[1].0.id,
        );
        let rec = FindingRecord {
            id: new_id(), project_id: req.project_id.clone(),
            exchange_id: Some(responses[1].0.id.clone()), rule_id: CHECK_ID.into(),
            title: "Response output consistent with POSIX shell command injection".into(),
            severity: "high".into(), category: "command_injection".into(), confidence: "medium".into(),
            description: format!(
                "Two marked POSIX shell arithmetic probes on {kind} parameter `{param}` produced distinct expected outputs at {}:{}{}. Review saved traffic and server execution context; this is a lead, not confirmed arbitrary command execution.",
                base.summary.host, base.summary.port, base.summary.path,
            ),
            evidence,
            remediation: "Pass untrusted values as arguments to fixed commands without a shell, or avoid invoking external commands.".into(),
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
        coverage.reason = Some("paired shell outputs were not independently observed".into());
    }
    summary.check_coverage.push(coverage);
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_inputs_and_probes_are_bounded_and_distinct() {
        assert!(command_like("CMD"));
        assert!(command_like("host"));
        assert!(!command_like("token"));
        let first = shell_probe();
        let second = shell_probe();
        assert_ne!(first.rendered, second.rendered);
        assert!(first.encoded_suffix.starts_with("%3Bprintf%20"));
        assert!(first.raw_suffix.contains(&first.expression));
        assert!(!first.rendered.contains("$(("));
    }
}
