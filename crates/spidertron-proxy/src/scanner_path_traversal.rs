//! Narrow Unix file-read check for the extended active audit profile.
//! The finding contains only exchange lineage, never copied file contents.

use crate::events::NodeEvent;
use crate::pools::{global_pool_manager, PoolOutcomeAction, RequestRateGate};
use crate::replay::{send_raw_request, ReplayRequestParams};
use crate::scanner::{bounded_text_body, mutate_query_param, ActiveScanRequest, ActiveScanSummary};
use crate::scanner_registry::{ActiveCheckCoverage, CheckCoverageStatus};
use spidertron_core::attribution::{new_id, now_ms, TrafficSource};
use spidertron_core::scope::is_in_scope;
use spidertron_store::{FindingRecord, ProjectStore};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast;

const CHECK_ID: &str = "active.unix_path_traversal_read";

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
    let mut coverage = ActiveCheckCoverage::new(CHECK_ID, &base.summary.id, "query");
    let Some((param, _)) = base
        .summary
        .query
        .split('&')
        .take(6)
        .filter_map(|part| part.split_once('='))
        .find(|(name, value)| path_like_parameter(name) && !value.is_empty())
    else {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "no valued path-like query parameter",
            false,
        );
        return Ok(summary);
    };
    coverage.insertion_point = format!("query:{param}");
    if base.summary.method != "GET"
        || base.summary.status_code != Some(200)
        || bounded_text_body(&base.resp_raw).is_none()
    {
        stop_check(
            &mut summary,
            coverage,
            CheckCoverageStatus::Skipped,
            "baseline is not a bounded successful GET response",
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
    let prefix = "%2e%2e%2f".repeat(8);
    let variants = [
        (
            "missing-file control",
            format!("{prefix}etc%2fspdr-missing-{}", new_id()),
        ),
        ("passwd traversal", format!("{prefix}etc%2fpasswd")),
    ];
    let mut responses = Vec::with_capacity(2);
    for (label, payload) in variants {
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            stop_check(
                &mut summary,
                coverage,
                CheckCoverageStatus::Incomplete,
                "cancelled",
                true,
            );
            return Ok(summary);
        }
        let pool_manager = global_pool_manager();
        let acquire = pool_manager.acquire_lease(
            store.as_ref(),
            &req.project_id,
            None,
            &base.summary.scheme,
            &base.summary.host,
            base.summary.port,
            &base.summary.path,
            true,
        );
        let admission = if let Some(flag) = cancelled {
            tokio::select! {
                result = acquire => Some(result),
                _ = async {
                    while !flag.load(Ordering::SeqCst) {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                } => None,
            }
        } else {
            Some(acquire.await)
        };
        let Some(admission) = admission else {
            stop_check(
                &mut summary,
                coverage,
                CheckCoverageStatus::Incomplete,
                "cancelled",
                true,
            );
            return Ok(summary);
        };
        let lease = match admission {
            Ok(lease) => lease,
            Err(reason) => {
                stop_check(
                    &mut summary,
                    coverage,
                    CheckCoverageStatus::Incomplete,
                    reason.to_string(),
                    true,
                );
                return Ok(summary);
            }
        };
        if let Some(gate) = rate_gate {
            if let Some(flag) = cancelled {
                tokio::select! {
                    _ = gate.wait() => {},
                    _ = async {
                        while !flag.load(Ordering::SeqCst) {
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        }
                    } => {
                        stop_check(&mut summary, coverage, CheckCoverageStatus::Incomplete,
                            "cancelled during rate wait", true);
                        return Ok(summary);
                    },
                }
            } else {
                gate.wait().await;
            }
        }
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            stop_check(
                &mut summary,
                coverage,
                CheckCoverageStatus::Incomplete,
                "cancelled",
                true,
            );
            return Ok(summary);
        }
        let live_rules = store
            .list_scope_rules(&req.project_id)
            .map_err(|error| error.to_string())?;
        if !is_in_scope(
            &live_rules,
            &base.summary.scheme,
            &base.summary.host,
            base.summary.port,
            &base.summary.path,
            false,
        ) {
            stop_check(
                &mut summary,
                coverage,
                CheckCoverageStatus::Incomplete,
                "scope revoked",
                true,
            );
            return Ok(summary);
        }
        let outcome = send_raw_request(
            Arc::clone(&store),
            events.clone(),
            ReplayRequestParams {
                project_id: req.project_id.clone(),
                target_host: base.summary.host.clone(),
                target_port: base.summary.port,
                use_tls: base.summary.scheme == "https",
                raw_request: mutate_query_param(&base.req_raw, param, &payload),
                auto_content_length: false,
                source: TrafficSource::Scanner,
                attribution: req.attribution.clone(),
                parent_exchange_id: Some(base.summary.id.clone()),
                run_passive: false,
                connect_ip: None,
                sni_override: None,
                protocol: Default::default(),
                raw_h2_headers: None,
                session_id: None,
                protected_fields: Vec::new(),
            },
        )
        .await;
        summary.probes_sent += 1;
        coverage
            .probe_exchange_ids
            .push(outcome.exchange.id.clone());
        if let Some(ref lease) = lease {
            let timed_out = outcome.exchange.failure_stage.contains("timeout")
                || outcome.error_text.to_ascii_lowercase().contains("timeout");
            if matches!(
                global_pool_manager().record_outcome(
                    store.as_ref(),
                    &req.project_id,
                    &lease.pool_id,
                    outcome.exchange.status_code,
                    timed_out,
                ),
                PoolOutcomeAction::PauseJob(_)
            ) {
                stop_check(
                    &mut summary,
                    coverage,
                    CheckCoverageStatus::Incomplete,
                    "resource pool paused",
                    true,
                );
                return Ok(summary);
            }
        }
        if outcome.raw_response.is_empty() {
            stop_check(
                &mut summary,
                coverage,
                CheckCoverageStatus::Error,
                format!("{label} returned no response"),
                true,
            );
            return Ok(summary);
        }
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
                "A traversal value in query parameter `{param}` produced a new Unix passwd-shaped response at {}:{}{}. Review the saved exchanges to confirm the file-read context.",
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
