use crate::models::*;
use crate::traits::{ProjectStore, StoreResult};
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::ActorAttribution;
use std::collections::HashMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationReport {
    pub projects: usize,
    pub tasks: usize,
    pub exchanges: usize,
    pub ws_frames: usize,
    pub replay_sessions: usize,
    pub replay_entries: usize,
    pub scope_rules: usize,
    pub rewrite_rules: usize,
    pub fuzz_jobs: usize,
    pub fuzz_results: usize,
    pub findings: usize,
    pub actions: usize,
    #[serde(default)]
    pub quickscan_reports: usize,
    #[serde(default)]
    pub crawl_depth_captures: usize,
}

const NODE_META_KEYS: &[&str] = &["node_ed25519_secret_hex", "ca_cert_pem", "ca_key_pem"];

/// Copy all projects, raw traffic, tasks, rules, fuzz jobs, findings, and named action audits
/// from one `ProjectStore` backend (e.g., SQLite) into another (e.g., PostgreSQL),
/// preserving exact raw outbound/inbound wire bytes, attributions, and task references.
pub fn migrate_store(
    src: &dyn ProjectStore,
    dst: &dyn ProjectStore,
) -> StoreResult<MigrationReport> {
    let mut report = MigrationReport::default();

    for key in NODE_META_KEYS {
        if let Some(val) = src.get_meta(key)? {
            dst.set_meta(key, &val)?;
        }
    }

    let mut taken_report_ids = None;
    let projects = src.list_projects()?;
    for proj in projects {
        let dst_proj = match dst.get_project_by_name(&proj.name)? {
            Some(existing) => existing,
            None => dst.create_project(&proj.name, &proj.description, &proj.created_by)?,
        };
        report.projects += 1;

        let mut saved_reports = crate::migrate_reports::ReportMigration::prepare(
            src, &proj.id, dst, &dst_proj.id, &mut taken_report_ids,
        )?;

        // 1. Tasks (preserve exact task IDs so all attributions & references stay intact)
        let mut task_id_map: HashMap<String, String> = HashMap::new();
        for mut task in src.list_tasks(&proj.id)? {
            let old_id = task.id.clone();
            task.project_id = dst_proj.id.clone();
            let saved = dst.create_task(&task)?;
            task_id_map.insert(old_id, saved.id);
            report.tasks += 1;
        }

        // 2. Scope & Rewrite rules
        for mut r in src.list_scope_rules(&proj.id)? {
            r.project_id = dst_proj.id.clone();
            dst.upsert_scope_rule(&r, "migration")?;
            report.scope_rules += 1;
        }
        for mut r in src.list_rewrite_rules(&proj.id)? {
            r.project_id = dst_proj.id.clone();
            dst.upsert_rewrite_rule(&r, "migration")?;
            report.rewrite_rules += 1;
        }

        // Capture the project high-water mark so live arrivals cannot extend a migration.
        let through_sequence = src.list_project_exchange_summaries_page(&proj.id, None, 1)?
            .first().map_or(0, |last| last.sequence_num);
        let mut after_sequence = 0;
        while after_sequence < through_sequence {
            let page = src.migration_exchange_ids(&proj.id, after_sequence, through_sequence)?;
            if page.is_empty() {
                break;
            }
            for (sequence, id) in page {
                after_sequence = sequence;
                let detail = src.get_exchange(&proj.id, &id)?.ok_or_else(|| {
                    crate::StoreError::NotFound(format!("exchange {id} disappeared during migration"))
                })?;
                let mapped_task = detail
                    .summary
                    .task_id
                    .as_ref()
                    .and_then(|t| task_id_map.get(t).cloned());
                let new_ex = NewExchange {
                    id: detail.summary.id.clone(),
                    project_id: dst_proj.id.clone(),
                    scheme: detail.summary.scheme,
                    host: detail.summary.host,
                    port: detail.summary.port,
                    method: detail.summary.method,
                    path: detail.summary.path,
                    query: detail.summary.query,
                    http_version: detail.summary.http_version,
                    status_code: detail.summary.status_code,
                    content_type: detail.summary.content_type,
                    duration_ms: detail.summary.duration_ms,
                    req_raw: detail.req_raw,
                    resp_raw: detail.resp_raw,
                    req_original_raw: detail.req_original_raw,
                    resp_original_raw: detail.resp_original_raw,
                    interim_responses_raw: detail.interim_responses_raw,
                    req_headers: detail.req_headers,
                    resp_headers: detail.resp_headers,
                    source: detail.summary.source,
                    attribution: ActorAttribution::new(
                        detail.summary.actor_name,
                        detail.summary.actor_kind,
                        mapped_task,
                    )
                    // Copied as stored: rows without a basis stay `unknown`.
                    .with_basis(detail.summary.attribution_basis),
                    parent_exchange_id: detail.summary.parent_exchange_id,
                    in_scope: detail.summary.in_scope,
                    intercepted: detail.summary.intercepted,
                    modified: detail.summary.modified,
                    is_websocket: detail.summary.is_websocket,
                    tags: detail.summary.tags,
                    notes: detail.summary.notes,
                    error_text: detail.summary.error_text,
                    attempt_state: detail.summary.attempt_state,
                    failure_stage: detail.summary.failure_stage,
                    transforms: detail.summary.transforms,
                    truncated: detail.summary.truncated,
                    created_at_ms: detail.summary.created_at_ms,
                };
                let inserted = dst.insert_exchange(&new_ex)?;
                if let Some(reports) = &mut saved_reports {
                    reports.record_exchange(&id, inserted.sequence_num);
                }
                report.exchanges += 1;

                // 4. WebSocket frames attached to this exchange
                for mut f in src.list_ws_frames(&proj.id, &id)? {
                    f.project_id = dst_proj.id.clone();
                    f.task_id = f.task_id.and_then(|t| task_id_map.get(&t).cloned());
                    dst.insert_ws_frame(&f)?;
                    report.ws_frames += 1;
                }
            }
        }

        // 5. Replay sessions & entries
        for mut sess in src.list_replay_sessions(&proj.id)? {
            let sid = sess.id.clone();
            sess.project_id = dst_proj.id.clone();
            sess.task_id = sess.task_id.and_then(|t| task_id_map.get(&t).cloned());
            dst.create_replay_session(&sess)?;
            report.replay_sessions += 1;

            for mut entry in src.list_replay_entries(&proj.id, &sid)? {
                entry.project_id = dst_proj.id.clone();
                entry.task_id = entry.task_id.and_then(|t| task_id_map.get(&t).cloned());
                dst.insert_replay_entry(&entry)?;
                report.replay_entries += 1;
            }
        }

        // 6. Fuzz jobs & results
        for mut job in src.list_fuzz_jobs(&proj.id)? {
            let jid = job.id.clone();
            job.project_id = dst_proj.id.clone();
            job.task_id = job.task_id.and_then(|t| task_id_map.get(&t).cloned());
            dst.insert_fuzz_job(&job)?;
            report.fuzz_jobs += 1;

            for mut res in src.list_fuzz_results(&proj.id, &jid)? {
                res.project_id = dst_proj.id.clone();
                dst.insert_fuzz_result(&res)?;
                report.fuzz_results += 1;
            }
        }

        // 7. Findings
        for mut finding in src.list_findings(&proj.id)? {
            finding.project_id = dst_proj.id.clone();
            finding.task_id = finding.task_id.and_then(|t| task_id_map.get(&t).cloned());
            dst.insert_finding(&finding)?;
            report.findings += 1;
        }

        // 8. Named attribution audit ledger
        let mut actions = src.list_actions(
            &proj.id,
            &ActionFilter {
                limit: 2000,
                ..Default::default()
            },
        )?;
        actions.sort_by_key(|a| a.created_at_ms);
        for mut act in actions {
            act.project_id = dst_proj.id.clone();
            act.task_id = act.task_id.and_then(|t| task_id_map.get(&t).cloned());
            dst.record_action(&act)?;
            report.actions += 1;
        }
        if let Some(reports) = saved_reports {
            let (jobs, pages) = reports.finish(dst, &dst_proj.id)?;
            report.quickscan_reports += jobs;
            report.crawl_depth_captures += pages;
        }
    }

    Ok(report)
}
