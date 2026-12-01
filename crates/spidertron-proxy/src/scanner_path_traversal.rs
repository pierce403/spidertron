//! Narrow Unix file-read check for the extended active audit profile.
//! The finding contains only exchange lineage, never copied file contents.

use crate::events::NodeEvent;
use crate::pools::RequestRateGate;
use crate::scanner::{bounded_text_body, form_parameter_names, mutate_form_param_occurrence, mutate_query_param_occurrence, ActiveScanRequest, ActiveScanSummary};
use crate::scanner_dispatch::{ActiveProbeDispatcher, ProbeDispatch};
use crate::scanner_json::{json_string_fields, mutate_json_string};
use crate::scanner_registry::{ActiveCheckCoverage, CheckCoverageStatus};
use spidertron_core::attribution::{new_id, now_ms};
use spidertron_core::http::find_header_end;
use spidertron_store::{ExchangeDetail, FindingRecord, ProjectStore};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync::broadcast;

const CHECK_ID: &str = "active.unix_path_traversal_read";

enum PathInsertion {
    Query { name: String, occurrence: usize },
    Form { name: String, occurrence: usize },
    Json { pointer: String, index: usize },
}

impl PathInsertion {
    fn kind(&self) -> &'static str {
        match self {
            Self::Query { .. } => "query",
            Self::Form { .. } => "form",
            Self::Json { .. } => "json",
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Query { name, occurrence } | Self::Form { name, occurrence } => {
                if *occurrence == 0 { name.clone() } else { format!("{name}#{}", occurrence + 1) }
            }
            Self::Json { pointer, .. } => pointer.clone(),
        }
    }

    fn mutate(&self, raw: &[u8], encoded: &str, plain: &str) -> Option<Vec<u8>> {
        match self {
            Self::Query { name, occurrence } =>
                mutate_query_param_occurrence(raw, name, *occurrence, encoded, false),
            Self::Form { name, occurrence } =>
                mutate_form_param_occurrence(raw, name, *occurrence, encoded),
            Self::Json { index, .. } => mutate_json_string(raw, *index, plain),
        }
    }
}

fn select_path_input(base: &ExchangeDetail, allow_state_changing: bool) -> Option<PathInsertion> {
    if base.summary.method.eq_ignore_ascii_case("GET") {
        let parts: Vec<_> = base.summary.query.split('&').take(6)
            .filter_map(|part| part.split_once('=')).collect();
        return parts.iter().position(|(name, value)|
            path_like_parameter(name) && !value.is_empty()).map(|index| {
                let name = parts[index].0;
                let occurrence = parts[..index].iter().filter(|(prior, _)| *prior == name).count();
                PathInsertion::Query { name: name.into(), occurrence }
            });
    }
    if !base.summary.method.eq_ignore_ascii_case("POST") || !allow_state_changing {
        return None;
    }
    if form_parameter_names(&base.req_raw).is_some() {
        let (_, offset, _) = find_header_end(&base.req_raw)?;
        let body = base.req_raw.get(offset..)?;
        let parts: Vec<_> = body.split(|byte| *byte == b'&').take(6)
            .filter_map(|part| {
                let equal = part.iter().position(|byte| *byte == b'=')?;
                Some((std::str::from_utf8(&part[..equal]).ok()?, &part[equal + 1..]))
            }).collect();
        return parts.iter().position(|(name, value)|
            path_like_parameter(name) && !value.is_empty()).map(|index| {
                let name = parts[index].0;
                let occurrence = parts[..index].iter().filter(|(prior, _)| *prior == name).count();
                PathInsertion::Form { name: name.into(), occurrence }
            });
    }
    json_string_fields(&base.req_raw)?.iter().take(6).enumerate()
        .find_map(|(index, field)| {
            let name = field.pointer.rsplit('/').next()?;
            let value = serde_json::from_slice::<String>(&base.req_raw[field.start..field.end]).ok()?;
            (path_like_parameter(name) && !value.is_empty()).then(|| PathInsertion::Json {
                pointer: format!("{}@{}", field.pointer, field.start), index,
            })
        })
}

fn path_like_parameter(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "file" | "filename" | "filepath" | "path" | "page" | "template" | "document" | "download"
    )
}

fn passwd_signature(body: &str) -> bool {
    let mut root = false;
    let mut other = false;
    for line in body.lines() {
        let columns: Vec<_> = line.split(':').collect();
        if columns.len() != 7
            || columns[0].is_empty()
            || columns[2].parse::<u32>().is_err()
            || columns[3].parse::<u32>().is_err()
            || !columns[5].starts_with('/')
            || !columns[6].starts_with('/')
        {
            continue;
        }
        if columns[0] == "root" && columns[2] == "0" && columns[3] == "0" {
            root = true;
        } else if columns[0] != "root" {
            other = true;
        }
    }
    root && other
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

pub(crate) async fn run_path_traversal_check(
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
    let mut coverage = ActiveCheckCoverage::new(CHECK_ID, &base.summary.id, "query_or_opted_in_post_value");
    let Some(input) = select_path_input(&base, req.allow_state_changing) else {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "no valued path-like GET query or opted-in validated POST form/JSON string parameter",
            false,
        );
        return Ok(summary);
    };
    let param = input.label();
    coverage.insertion_point = format!("{}:{param}", input.kind());
    if base.summary.status_code != Some(200)
        || bounded_text_body(&base.resp_raw).is_none()
    {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "baseline is not a bounded successful response",
            false,
        );
        return Ok(summary);
    }
    if max_probes.saturating_sub(summary.probes_sent) < 2 {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "two-request control and traversal budget unavailable",
            true,
        );
        return Ok(summary);
    }

    // Both probes use the same traversal prefix. The random missing-file control
    // catches static content and error pages before considering a file-read lead.
    let encoded_prefix = "%2e%2e%2f".repeat(8);
    let plain_prefix = "../".repeat(8);
    let missing_name = format!("spdr-missing-{}", new_id());
    let variants = [
        (
            "missing-file control",
            format!("{encoded_prefix}etc%2f{missing_name}"),
            format!("{plain_prefix}etc/{missing_name}"),
        ),
        ("passwd traversal", format!("{encoded_prefix}etc%2fpasswd"), format!("{plain_prefix}etc/passwd")),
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
    for (label, encoded, plain) in variants {
        let raw_request = input.mutate(&base.req_raw, &encoded, &plain)
            .ok_or_else(|| "recorded path input changed during traversal audit".to_string())?;
        let outcome = match dispatcher.send_with_content_length(raw_request, input.kind() != "query").await? {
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
                    format!("{label}: {reason}"),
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
                format!("{label} response exceeded the bounded text view"),
                true,
            );
            return Ok(summary);
        };
        responses.push((outcome.exchange, body));
    }

    let baseline_body = bounded_text_body(&base.resp_raw).expect("bounded baseline checked above");
    let observed = responses[1].0.status_code == Some(200)
        && passwd_signature(&responses[1].1)
        && !passwd_signature(&baseline_body)
        && !passwd_signature(&responses[0].1);
    coverage.status = CheckCoverageStatus::Completed;
    if observed {
        let evidence = format!(
            "Baseline exchange #{} ({}), missing-file control exchange #{} ({}), and traversal probe exchange #{} ({}). Only the traversal response contained two Unix passwd-shaped account records including root UID/GID 0; raw file content is retained only in the local exchange.",
            base.summary.sequence_num, base.summary.id,
            responses[0].0.sequence_num, responses[0].0.id,
            responses[1].0.sequence_num, responses[1].0.id,
        );
        let rec = FindingRecord {
            id: new_id(), project_id: req.project_id.clone(),
            exchange_id: Some(responses[1].0.id.clone()),
            rule_id: CHECK_ID.into(),
            title: "Unix file-read response consistent with path traversal".into(),
            severity: "high".into(), category: "path_traversal".into(), confidence: "medium".into(),
            description: format!(
                "A traversal value in {} parameter `{param}` produced a new Unix passwd-shaped response at {}:{}{}. Review the saved exchanges to confirm the file-read context.",
                input.kind(),
                base.summary.host, base.summary.port, base.summary.path,
            ),
            evidence,
            remediation: "Allow only intended file names and verify the canonical path remains under the permitted root before reading.".into(),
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
        coverage.reason =
            Some("no new Unix passwd-shaped response after control comparison".into());
    }
    summary.check_coverage.push(coverage);
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::{passwd_signature, path_like_parameter};

    #[test]
    fn limits_candidates_and_requires_two_structured_account_rows() {
        assert!(path_like_parameter("FilePath"));
        assert!(!path_like_parameter("q"));
        assert!(passwd_signature(
            "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        ));
        assert!(!passwd_signature("root:x:0:0:root:/root:/bin/sh\n"));
        assert!(!passwd_signature(
            "<html>root:x:0:0:root:/root:/bin/sh daemon:x:1:1</html>"
        ));
        assert!(!passwd_signature(
            "user:x:1000:1000:User:/home/user:/bin/sh\n"
        ));
    }
}
