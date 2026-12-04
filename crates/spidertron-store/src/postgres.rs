use crate::models::*;
use crate::schema::{exchange_upgrade_columns, migration_statements, SqlDialect};
use crate::traits::{ProjectStore, StoreError, StoreResult};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use postgres::{Client, NoTls, Row};
use regex::Regex;
use spidertron_core::attribution::{new_id, now_ms, ActorKind, TrafficSource};
use spidertron_core::fuzzer::AttackMode;
use spidertron_core::http::RawHeader;
use spidertron_core::rewrite::{RewriteDirection, RewriteRule, RewriteTarget};
use spidertron_core::scope::{ScopeRule, ScopeRuleType};
use spidertron_core::ws::WsDirection;
use std::sync::Mutex;

/// The synchronous `postgres` client owns a Tokio runtime internally. Its
/// methods must not enter that runtime from an already-running async task.
fn pg_call<T: Send>(f: impl FnOnce() -> StoreResult<T> + Send) -> StoreResult<T> {
    match tokio::runtime::Handle::try_current() {
        Err(_) => f(),
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        Ok(_) => std::thread::scope(|scope| {
            scope.spawn(f).join().map_err(|_| {
                StoreError::Db("postgres worker thread panicked".into())
            })?
        }),
    }
}

/// Native PostgreSQL implementation of `ProjectStore` for scaling beyond single-file SQLite.
pub struct PostgresStore {
    client: Mutex<Option<Client>>,
}

impl PostgresStore {
    pub fn connect(database_url: &str) -> StoreResult<Self> {
        pg_call(|| {
            let mut client = Client::connect(database_url, NoTls).map_err(map_pg)?;
            for stmt in migration_statements(SqlDialect::Postgres) {
                client.batch_execute(&stmt).map_err(map_pg)?;
            }
            for (col_name, col_def) in exchange_upgrade_columns(SqlDialect::Postgres) {
                let alter = format!("ALTER TABLE exchanges ADD COLUMN IF NOT EXISTS {col_name} {col_def}");
                client.batch_execute(&alter).map_err(map_pg)?;
            }
            let mut tx = client.transaction().map_err(map_pg)?;
            tx.batch_execute("ALTER TABLE crawl_reports ADD COLUMN IF NOT EXISTS created_at_ms BIGINT").map_err(map_pg)?;
            // An older database can contain damaged JSON. Backfill in bounded batches
            // and leave the saved bytes intact so one bad report cannot prevent startup.
            let mut after = None::<String>;
            loop {
                let rows = tx.query("SELECT job_id,report_json FROM crawl_reports WHERE created_at_ms IS NULL
                    AND ($1::text IS NULL OR job_id>$1) ORDER BY job_id LIMIT 64", &[&after]).map_err(map_pg)?;
                if rows.is_empty() { break; }
                for row in rows {
                    let id: String = row.get(0);
                    let json: &str = row.get(1);
                    tx.execute("UPDATE crawl_reports SET created_at_ms=$2 WHERE job_id=$1",
                        &[&id, &crate::report_created_at(json)]).map_err(map_pg)?;
                    after = Some(id);
                }
            }
            tx.batch_execute(crate::schema::REPORT_RECENCY_INDEX).map_err(map_pg)?;
            tx.commit().map_err(map_pg)?;
            Ok(Self { client: Mutex::new(Some(client)) })
        })
    }

    fn with_client<T: Send>(&self, operation: impl FnOnce(&mut Client) -> StoreResult<T> + Send) -> StoreResult<T> {
        pg_call(|| {
            let mut guard = self.client.lock().map_err(|_| StoreError::Db("postgres client mutex poisoned".into()))?;
            operation(guard.as_mut().expect("client is present until store drop"))
        })
    }
}

impl Drop for PostgresStore {
    fn drop(&mut self) {
        let slot = self.client.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(client) = slot.take() {
            // Closing the synchronous client also drives its private runtime.
            let _ = pg_call(|| { drop(client); Ok(()) });
        }
    }
}

fn map_pg(e: postgres::Error) -> StoreError {
    if let Some(db_err) = e.as_db_error() {
        if db_err.code().code() == "23505" {
            return StoreError::Conflict(db_err.message().to_string());
        }
    }
    StoreError::Db(e.to_string())
}

fn bool_i32(v: bool) -> i32 {
    if v { 1 } else { 0 }
}

fn sanitize_task_pg(client: &mut Client, project_id: &str, task_id: Option<&str>) -> Option<String> {
    let tid = task_id?.trim();
    if tid.is_empty() {
        return None;
    }
    client
        .query_opt(
            "SELECT id FROM tasks WHERE id = $1 AND project_id = $2",
            &[&tid, &project_id],
        )
        .ok()
        .flatten()
        .map(|r| r.get::<_, String>(0))
}

impl ProjectStore for PostgresStore {
    fn backend_name(&self) -> &'static str {
        "postgres"
    }

    fn save_crawl_report_at(&self, project: &str, id: &str, status: &str, created_at_ms: i64, json: &str) -> StoreResult<()> {
        self.with_client(|c| {
            let count = c
                .execute(
                    "INSERT INTO crawl_reports(project_id,job_id,status,report_json,created_at_ms) VALUES ($1,$2,$3,$4,$5)
                ON CONFLICT(job_id) DO UPDATE SET status=excluded.status, report_json=excluded.report_json, created_at_ms=excluded.created_at_ms
                WHERE crawl_reports.project_id=excluded.project_id",
                    &[&project, &id, &status, &json, &created_at_ms],
                )
                .map_err(map_pg)?;
            if count == 0 {
                return Err(StoreError::Conflict(
                    "crawl report belongs to another project".into(),
                ));
            }
            Ok(())
        })
    }

    fn crawl_report(&self, project: &str, id: &str) -> StoreResult<Option<String>> {
        self.with_client(|c| {
            Ok(c.query_opt(
                "SELECT report_json FROM crawl_reports WHERE project_id=$1 AND job_id=$2",
                &[&project, &id],
            )
            .map_err(map_pg)?
            .map(|row| row.get(0)))
        })
    }

    fn crawl_reports(&self, project: &str, running_only: bool) -> StoreResult<Vec<(String, String)>> {
        let sql = if running_only {
            "SELECT job_id,report_json FROM crawl_reports WHERE project_id=$1 AND status='running'"
        } else {
            "SELECT job_id,report_json FROM crawl_reports WHERE project_id=$1"
        };
        self.with_client(|c| {
            Ok(c.query(sql, &[&project])
                .map_err(map_pg)?
                .into_iter()
                .map(|row| (row.get(0), row.get(1)))
                .collect())
        })
    }

    fn recent_crawl_reports(&self, project: &str, limit: i64, offset: i64) -> StoreResult<Vec<(String, String)>> {
        self.with_client(|client| {
            Ok(client.query("SELECT job_id,report_json FROM crawl_reports WHERE project_id=$1
                ORDER BY created_at_ms DESC,job_id DESC LIMIT $2 OFFSET $3", &[&project, &limit, &offset])
                .map_err(map_pg)?.into_iter().map(|row| (row.get(0), row.get(1))).collect())
        })
    }

    fn get_meta(&self, key: &str) -> StoreResult<Option<String>> {
        self.with_client(|c| {
            let row = c
                .query_opt("SELECT value FROM node_meta WHERE key = $1", &[&key])
                .map_err(map_pg)?;
            Ok(row.map(|r| r.get(0)))
        })
    }

    fn set_meta(&self, key: &str, value: &str) -> StoreResult<()> {
        self.with_client(|c| {
            c.execute(
                "INSERT INTO node_meta (key, value) VALUES ($1, $2)
                 ON CONFLICT(key) DO UPDATE SET value = EXCLUDED.value",
                &[&key, &value],
            )
            .map_err(map_pg)?;
            Ok(())
        })
    }

    fn create_project(&self, name: &str, description: &str, created_by: &str) -> StoreResult<Project> {
        self.with_client(|c| {
            let now = now_ms();
            let project = Project {
                id: new_id(),
                name: name.trim().to_string(),
                description: description.to_string(),
                created_by: created_by.to_string(),
                created_at_ms: now,
                updated_at_ms: now,
            };
            c.execute(
                "INSERT INTO projects (id, name, description, created_by, created_at_ms, updated_at_ms)
                 VALUES ($1, $2, $3, $4, $5, $6)",
                &[
                    &project.id,
                    &project.name,
                    &project.description,
                    &project.created_by,
                    &project.created_at_ms,
                    &project.updated_at_ms,
                ],
            )
            .map_err(map_pg)?;
            Ok(project)
        })
    }

    fn get_project(&self, id: &str) -> StoreResult<Option<Project>> {
        self.with_client(|c| {
            let row = c
                .query_opt(
                    "SELECT id, name, description, created_by, created_at_ms, updated_at_ms
                     FROM projects WHERE id = $1",
                    &[&id],
                )
                .map_err(map_pg)?;
            Ok(row.map(pg_row_project))
        })
    }

    fn get_project_by_name(&self, name: &str) -> StoreResult<Option<Project>> {
        self.with_client(|c| {
            let row = c
                .query_opt(
                    "SELECT id, name, description, created_by, created_at_ms, updated_at_ms
                     FROM projects WHERE name = $1",
                    &[&name],
                )
                .map_err(map_pg)?;
            Ok(row.map(pg_row_project))
        })
    }

    fn list_projects(&self) -> StoreResult<Vec<Project>> {
        self.with_client(|c| {
            let rows = c
                .query(
                    "SELECT id, name, description, created_by, created_at_ms, updated_at_ms
                     FROM projects ORDER BY created_at_ms ASC",
                    &[],
                )
                .map_err(map_pg)?;
            Ok(rows.into_iter().map(pg_row_project).collect())
        })
    }

    fn create_task(&self, task: &TaskRecord) -> StoreResult<TaskRecord> {
        self.with_client(|c| {
            c.execute(
                "INSERT INTO tasks (id, project_id, title, description, status, assignee, external_ref, created_by, created_at_ms, updated_at_ms)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                &[
                    &task.id,
                    &task.project_id,
                    &task.title,
                    &task.description,
                    &task.status,
                    &task.assignee,
                    &task.external_ref,
                    &task.created_by,
                    &task.created_at_ms,
                    &task.updated_at_ms,
                ],
            )
            .map_err(map_pg)?;
            Ok(task.clone())
        })
    }

    fn update_task(
        &self,
        project_id: &str,
        task_id: &str,
        status: Option<&str>,
        assignee: Option<&str>,
        title: Option<&str>,
        description: Option<&str>,
        external_ref: Option<&str>,
    ) -> StoreResult<TaskRecord> {
        self.with_client(|c| {
            let existing = self
                .get_task(project_id, task_id)?
                .ok_or_else(|| StoreError::NotFound(format!("task {task_id}")))?;
            let updated = TaskRecord {
                title: title.map(|s| s.to_string()).unwrap_or(existing.title),
                description: description.map(|s| s.to_string()).unwrap_or(existing.description),
                status: status.map(|s| s.to_string()).unwrap_or(existing.status),
                assignee: assignee.map(|s| s.to_string()).unwrap_or(existing.assignee),
                external_ref: external_ref.map(|s| s.to_string()).unwrap_or(existing.external_ref),
                updated_at_ms: now_ms(),
                ..existing
            };
            c.execute(
                "UPDATE tasks SET title = $1, description = $2, status = $3, assignee = $4, external_ref = $5, updated_at_ms = $6
                 WHERE id = $7 AND project_id = $8",
                &[
                    &updated.title,
                    &updated.description,
                    &updated.status,
                    &updated.assignee,
                    &updated.external_ref,
                    &updated.updated_at_ms,
                    &updated.id,
                    &updated.project_id,
                ],
            )
            .map_err(map_pg)?;
            Ok(updated)
        })
    }

    fn get_task(&self, project_id: &str, task_id: &str) -> StoreResult<Option<TaskRecord>> {
        self.with_client(|c| {
            let row = c
                .query_opt(
                    "SELECT id, project_id, title, description, status, assignee, external_ref, created_by, created_at_ms, updated_at_ms
                     FROM tasks WHERE id = $1 AND project_id = $2",
                    &[&task_id, &project_id],
                )
                .map_err(map_pg)?;
            Ok(row.map(pg_row_task))
        })
    }

    fn list_tasks(&self, project_id: &str) -> StoreResult<Vec<TaskRecord>> {
        self.with_client(|c| {
            let rows = c
                .query(
                    "SELECT id, project_id, title, description, status, assignee, external_ref, created_by, created_at_ms, updated_at_ms
                     FROM tasks WHERE project_id = $1 ORDER BY updated_at_ms DESC",
                    &[&project_id],
                )
                .map_err(map_pg)?;
            Ok(rows.into_iter().map(pg_row_task).collect())
        })
    }

    fn insert_exchange(&self, ex: &NewExchange) -> StoreResult<ExchangeSummary> {
        self.with_client(|c| {
            let mut tx = c.transaction().map_err(map_pg)?;

            let next_seq: i64 = tx
                .query_one(
                    "SELECT COALESCE(MAX(sequence_num), 0) + 1 FROM exchanges WHERE project_id = $1",
                    &[&ex.project_id],
                )
                .map_err(map_pg)?
                .get(0);

            let valid_task_id = ex.attribution.task_id.as_deref().and_then(|tid| {
                let trimmed = tid.trim();
                if trimmed.is_empty() {
                    return None;
                }
                tx.query_opt(
                    "SELECT id FROM tasks WHERE id = $1 AND project_id = $2",
                    &[&trimmed, &ex.project_id],
                )
                .ok()
                .flatten()
                .map(|r| r.get::<_, String>(0))
            });

            let valid_parent_id = ex.parent_exchange_id.as_deref().and_then(|pid| {
                tx.query_opt(
                    "SELECT id FROM exchanges WHERE id = $1 AND project_id = $2",
                    &[&pid, &ex.project_id],
                )
                .ok()
                .flatten()
                .map(|r| r.get::<_, String>(0))
            });

            let req_headers_json = serde_json::to_string(&ex.req_headers).unwrap_or_else(|_| "[]".into());
            let resp_headers_json = serde_json::to_string(&ex.resp_headers).unwrap_or_else(|_| "[]".into());
            let tags_json = serde_json::to_string(&ex.tags).unwrap_or_else(|_| "[]".into());
            let transforms_json = serde_json::to_string(&ex.transforms).unwrap_or_else(|_| "[]".into());
            let interim_b64: Vec<String> = ex
                .interim_responses_raw
                .iter()
                .map(|b| STANDARD.encode(b))
                .collect();
            let interim_resp_json = serde_json::to_string(&interim_b64).unwrap_or_else(|_| "[]".into());
            let attempt_state = if ex.attempt_state.trim().is_empty() {
                "completed".to_string()
            } else {
                ex.attempt_state.clone()
            };
            let req_len = ex.req_raw.len() as i64;
            let resp_len = ex.resp_raw.len() as i64;
            let port_i32 = ex.port as i32;
            let status_i32 = ex.status_code.map(|s| s as i32);
            let source_str = ex.source.as_str();
            let kind_str = ex.attribution.actor_kind.as_str();
            let in_scope = bool_i32(ex.in_scope);
            let intercepted = bool_i32(ex.intercepted);
            let modified = bool_i32(ex.modified);
            let is_ws = bool_i32(ex.is_websocket);
            let truncated = bool_i32(ex.truncated);

            tx.execute(
                "INSERT INTO exchanges (
                    id, project_id, sequence_num, scheme, host, port, method, path, query, http_version,
                    status_code, content_type, req_len, resp_len, duration_ms,
                    req_raw, resp_raw, req_original_raw, resp_original_raw, interim_resp_json,
                    req_headers_json, resp_headers_json,
                    source, actor_name, actor_kind, task_id, parent_exchange_id,
                    in_scope, intercepted, modified, is_websocket, tags_json, notes, error_text,
                    attempt_state, failure_stage, transforms_json, truncated, created_at_ms
                 ) VALUES (
                    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                    $11, $12, $13, $14, $15,
                    $16, $17, $18, $19, $20,
                    $21, $22,
                    $23, $24, $25, $26, $27,
                    $28, $29, $30, $31, $32, $33, $34,
                    $35, $36, $37, $38, $39
                 )",
                &[
                    &ex.id,
                    &ex.project_id,
                    &next_seq,
                    &ex.scheme,
                    &ex.host,
                    &port_i32,
                    &ex.method,
                    &ex.path,
                    &ex.query,
                    &ex.http_version,
                    &status_i32,
                    &ex.content_type,
                    &req_len,
                    &resp_len,
                    &ex.duration_ms,
                    &ex.req_raw,
                    &ex.resp_raw,
                    &ex.req_original_raw,
                    &ex.resp_original_raw,
                    &interim_resp_json,
                    &req_headers_json,
                    &resp_headers_json,
                    &source_str,
                    &ex.attribution.actor_name,
                    &kind_str,
                    &valid_task_id,
                    &valid_parent_id,
                    &in_scope,
                    &intercepted,
                    &modified,
                    &is_ws,
                    &tags_json,
                    &ex.notes,
                    &ex.error_text,
                    &attempt_state,
                    &ex.failure_stage,
                    &transforms_json,
                    &truncated,
                    &ex.created_at_ms,
                ],
            )
            .map_err(map_pg)?;

            tx.commit().map_err(map_pg)?;

            Ok(ExchangeSummary {
                id: ex.id.clone(),
                project_id: ex.project_id.clone(),
                sequence_num: next_seq,
                scheme: ex.scheme.clone(),
                host: ex.host.clone(),
                port: ex.port,
                method: ex.method.clone(),
                path: ex.path.clone(),
                query: ex.query.clone(),
                http_version: ex.http_version.clone(),
                status_code: ex.status_code,
                content_type: ex.content_type.clone(),
                req_len,
                resp_len,
                duration_ms: ex.duration_ms,
                source: ex.source.clone(),
                actor_name: ex.attribution.actor_name.clone(),
                actor_kind: ex.attribution.actor_kind.clone(),
                task_id: valid_task_id,
                parent_exchange_id: valid_parent_id,
                in_scope: ex.in_scope,
                intercepted: ex.intercepted,
                modified: ex.modified,
                is_websocket: ex.is_websocket,
                tags: ex.tags.clone(),
                notes: ex.notes.clone(),
                error_text: ex.error_text.clone(),
                attempt_state,
                failure_stage: ex.failure_stage.clone(),
                transforms: ex.transforms.clone(),
                truncated: ex.truncated,
                created_at_ms: ex.created_at_ms,
            })
        })
    }

    fn get_exchange(&self, project_id: &str, exchange_id: &str) -> StoreResult<Option<ExchangeDetail>> {
        self.with_client(|c| {
            let row = c
                .query_opt(
                    "SELECT id, project_id, sequence_num, scheme, host, port, method, path, query, http_version,
                            status_code, content_type, req_len, resp_len, duration_ms,
                            source, actor_name, actor_kind, task_id, parent_exchange_id,
                            in_scope, intercepted, modified, is_websocket, tags_json, notes, error_text, created_at_ms,
                            attempt_state, failure_stage, transforms_json, truncated,
                            req_raw, resp_raw, req_original_raw, resp_original_raw, interim_resp_json,
                            req_headers_json, resp_headers_json
                     FROM exchanges WHERE id = $1 AND project_id = $2",
                    &[&exchange_id, &project_id],
                )
                .map_err(map_pg)?;

            Ok(row.map(|r| {
                let summary = pg_row_exchange_summary(&r);
                let req_raw: Vec<u8> = r.get(32);
                let resp_raw: Vec<u8> = r.get(33);
                let req_orig: Vec<u8> = r.get(34);
                let resp_orig: Vec<u8> = r.get(35);
                let interim_json: String = r.get(36);
                let req_h_str: String = r.get(37);
                let resp_h_str: String = r.get(38);
                let req_headers: Vec<RawHeader> = serde_json::from_str(&req_h_str).unwrap_or_default();
                let resp_headers: Vec<RawHeader> = serde_json::from_str(&resp_h_str).unwrap_or_default();
                let interim_b64: Vec<String> = serde_json::from_str(&interim_json).unwrap_or_default();
                let interim_raw: Vec<Vec<u8>> = interim_b64
                    .into_iter()
                    .filter_map(|s| STANDARD.decode(s).ok())
                    .collect();
                ExchangeDetail::from_parts(
                    summary,
                    req_raw,
                    resp_raw,
                    req_orig,
                    resp_orig,
                    interim_raw,
                    req_headers,
                    resp_headers,
                )
            }))
        })
    }

    fn list_exchanges(&self, project_id: &str, filter: &ExchangeFilter) -> StoreResult<Vec<ExchangeSummary>> {
        self.with_client(|c| {
            let limit = if filter.limit == 0 { 200 } else { filter.limit.min(5000) };

            let regex_search = match (&filter.search, filter.is_regex) {
                (Some(s), true) if !s.is_empty() => Some(
                    Regex::new(s).map_err(|e| StoreError::InvalidQuery(format!("invalid regex: {e}")))?,
                ),
                _ => None,
            };
            let substr_search = match (&filter.search, filter.is_regex) {
                (Some(s), false) if !s.is_empty() => Some(s.to_ascii_lowercase()),
                _ => None,
            };

            let rows = c
                .query(
                    "SELECT id, project_id, sequence_num, scheme, host, port, method, path, query, http_version,
                            status_code, content_type, req_len, resp_len, duration_ms,
                            source, actor_name, actor_kind, task_id, parent_exchange_id,
                            in_scope, intercepted, modified, is_websocket, tags_json, notes, error_text, created_at_ms,
                            attempt_state, failure_stage, transforms_json, truncated,
                            req_raw, resp_raw
                     FROM exchanges WHERE project_id = $1 ORDER BY sequence_num DESC",
                    &[&project_id],
                )
                .map_err(map_pg)?;

            let mut results = Vec::new();
            let mut skipped = 0usize;
            for r in rows {
                let summary = pg_row_exchange_summary(&r);
                let req_raw: Vec<u8> = r.get(32);
                let resp_raw: Vec<u8> = r.get(33);
                if !pg_matches_filter(
                    &summary,
                    &req_raw,
                    &resp_raw,
                    filter,
                    regex_search.as_ref(),
                    substr_search.as_deref(),
                ) {
                    continue;
                }
                if skipped < filter.offset {
                    skipped += 1;
                    continue;
                }
                results.push(summary);
                if results.len() >= limit {
                    break;
                }
            }
            Ok(results)
        })
    }

    fn list_exchange_summaries(&self, project_id: &str, limit: usize) -> StoreResult<Vec<ExchangeSummary>> {
        self.with_client(|c| {
            let cap = if limit == 0 { 25_000 } else { limit.min(100_000) } as i64;
            let rows = c
                .query(
                    "SELECT id, project_id, sequence_num, scheme, host, port, method, path, query, http_version,
                            status_code, content_type, req_len, resp_len, duration_ms,
                            source, actor_name, actor_kind, task_id, parent_exchange_id,
                            in_scope, intercepted, modified, is_websocket, tags_json, notes, error_text, created_at_ms,
                            attempt_state, failure_stage, transforms_json, truncated
                     FROM exchanges
                     WHERE project_id = $1
                     ORDER BY sequence_num DESC
                     LIMIT $2",
                    &[&project_id, &cap],
                )
                .map_err(map_pg)?;
            Ok(rows.iter().map(pg_row_exchange_summary).collect())
        })
    }

    fn list_project_exchange_summaries_page(&self, project_id: &str, before_sequence: Option<i64>, limit: usize) -> StoreResult<Vec<ExchangeSummary>> {
        self.with_client(|c| {
            let cap = limit.clamp(1, 1000) as i64;
            let cursor_clause = if before_sequence.is_some() { "AND sequence_num < $3" } else { "" };
            let sql = format!(
                "SELECT id, project_id, sequence_num, scheme, host, port, method, path, query, http_version,
                        status_code, content_type, req_len, resp_len, duration_ms,
                        source, actor_name, actor_kind, task_id, parent_exchange_id,
                        in_scope, intercepted, modified, is_websocket, tags_json, notes, error_text, created_at_ms,
                        attempt_state, failure_stage, transforms_json, truncated
                 FROM exchanges
                 WHERE project_id = $1 {cursor_clause}
                 ORDER BY sequence_num DESC LIMIT $2"
            );
            let rows = match before_sequence {
                Some(before) => c.query(&sql, &[&project_id, &cap, &before]),
                None => c.query(&sql, &[&project_id, &cap]),
            }.map_err(map_pg)?;
            Ok(rows.iter().map(pg_row_exchange_summary).collect())
        })
    }

    fn migration_exchange_ids(
        &self,
        project_id: &str,
        after_sequence: i64,
        through_sequence: i64,
    ) -> StoreResult<Vec<(i64, String)>> {
        self.with_client(|c| {
            let rows = c.query(
                "SELECT sequence_num, id FROM exchanges
                 WHERE project_id = $1 AND sequence_num > $2 AND sequence_num <= $3
                 ORDER BY sequence_num LIMIT 1000",
                &[&project_id, &after_sequence, &through_sequence],
            ).map_err(map_pg)?;
            Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
        })
    }

    fn list_origin_exchange_summaries_page(&self, project_id: &str, scheme: &str, host: &str, port: u16, before_sequence: Option<i64>, limit: usize) -> StoreResult<Vec<ExchangeSummary>> {
        self.with_client(|c| {
            let cap = limit.clamp(1, 1000) as i64;
            let port_i32 = port as i32;
            let cursor_clause = if before_sequence.is_some() { "AND sequence_num < $6" } else { "" };
            let sql = format!(
                "SELECT id, project_id, sequence_num, scheme, host, port, method, path, query, http_version,
                        status_code, content_type, req_len, resp_len, duration_ms,
                        source, actor_name, actor_kind, task_id, parent_exchange_id,
                        in_scope, intercepted, modified, is_websocket, tags_json, notes, error_text, created_at_ms,
                        attempt_state, failure_stage, transforms_json, truncated
                 FROM exchanges
                 WHERE project_id = $1 AND scheme = $2 AND host = $3 AND port = $4
                       {cursor_clause}
                 ORDER BY sequence_num DESC LIMIT $5"
            );
            let rows = match before_sequence {
                Some(before) => c.query(&sql, &[&project_id, &scheme, &host, &port_i32, &cap, &before]),
                None => c.query(&sql, &[&project_id, &scheme, &host, &port_i32, &cap]),
            }.map_err(map_pg)?;
            Ok(rows.iter().map(pg_row_exchange_summary).collect())
        })
    }

    fn save_migrated_crawl_report_rows(
        &self,
        project_id: &str,
        previous: Option<&str>,
        json: &str,
        snapshots: &[(String, String, String)],
        captures: &[(String, u32, i64)],
    ) -> StoreResult<()> {
        let key = crate::quickscan_jobs_key(project_id);
        self.with_client(|client| {
            let mut tx = client.transaction().map_err(map_pg)?;
            let updated = match previous {
                Some(old) => tx.execute("UPDATE node_meta SET value=$2 WHERE key=$1 AND value=$3", &[&key, &json, &old]),
                None => tx.execute("INSERT INTO node_meta(key,value) VALUES ($1,$2) ON CONFLICT DO NOTHING", &[&key, &json]),
            }.map_err(map_pg)?;
            if updated != 1 {
                return Err(StoreError::Conflict("destination Quickscan reports changed during migration".into()));
            }
            let insert = tx.prepare("INSERT INTO crawl_page_captures(project_id,job_id,depth,sequence_num) VALUES ($1,$2,$3,$4)").map_err(map_pg)?;
            for (id, status, snapshot) in snapshots {
                tx.execute("INSERT INTO crawl_reports(project_id,job_id,status,report_json,created_at_ms) VALUES ($1,$2,$3,$4,$5)",
                    &[&project_id,id,status,snapshot,&crate::report_created_at(snapshot)]).map_err(map_pg)?;
            }
            for (job, depth, sequence) in captures {
                tx.execute(&insert, &[&project_id, &job, &(*depth as i32), &sequence]).map_err(map_pg)?;
            }
            tx.commit().map_err(map_pg)
        })
    }

    fn index_crawl_capture(&self, project_id: &str, job_id: &str, depth: u32, sequence_num: i64) -> StoreResult<()> {
        self.with_client(|c| {
            c.execute("INSERT INTO crawl_page_captures(project_id,job_id,depth,sequence_num) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
                &[&project_id, &job_id, &(depth as i32), &sequence_num]).map_err(map_pg)?;
            Ok(())
        })
    }

    fn list_crawl_captures(&self, project_id: &str, job_id: &str, depth: u32, after: i64, limit: usize) -> StoreResult<Vec<CrawlPageCapture>> {
        self.with_client(|c| {
            let rows = c.query("SELECT e.id,e.sequence_num,e.method,e.scheme,e.host,e.port,e.path,e.query,e.status_code
                     FROM crawl_page_captures p JOIN exchanges e ON e.project_id=p.project_id AND e.sequence_num=p.sequence_num
                     WHERE p.project_id=$1 AND p.job_id=$2 AND p.depth=$3 AND p.sequence_num>$4
                     ORDER BY p.sequence_num LIMIT $5",
                &[&project_id, &job_id, &(depth as i32), &after, &(limit as i64)]).map_err(map_pg)?;
            Ok(rows.iter().map(|r| CrawlPageCapture {
                exchange_id: r.get(0), sequence_num: r.get(1), method: r.get(2), scheme: r.get(3),
                host: r.get(4), port: r.get::<_, i32>(5) as u16, path: r.get(6), query: r.get(7),
                status_code: r.get::<_, Option<i32>>(8).map(|v| v as u16),
            }).collect())
        })
    }

    fn update_exchange_annotation(&self, project_id: &str, exchange_id: &str, tags: &[String], notes: &str) -> StoreResult<()> {
        self.with_client(|c| {
            let tags_json = serde_json::to_string(tags).unwrap_or_else(|_| "[]".into());
            let n = c
                .execute(
                    "UPDATE exchanges SET tags_json = $1, notes = $2 WHERE id = $3 AND project_id = $4",
                    &[&tags_json, &notes, &exchange_id, &project_id],
                )
                .map_err(map_pg)?;
            if n == 0 {
                return Err(StoreError::NotFound(format!("exchange {exchange_id}")));
            }
            Ok(())
        })
    }

    fn insert_ws_frame(&self, frame: &WsFrameRecord) -> StoreResult<WsFrameRecord> {
        self.with_client(|c| {
            let valid_task = sanitize_task_pg(c, &frame.project_id, frame.task_id.as_deref());
            let dir = frame.direction.as_str();
            let op = frame.opcode as i32;
            let fin = bool_i32(frame.fin);
            let modified = bool_i32(frame.modified);
            let dropped = bool_i32(frame.dropped);
            let kind = frame.actor_kind.as_str();
            c.execute(
                "INSERT INTO ws_frames (
                    id, project_id, exchange_id, frame_index, direction, opcode, fin,
                    payload_raw, payload_text, modified, dropped, actor_name, actor_kind, task_id, created_at_ms
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
                &[
                    &frame.id,
                    &frame.project_id,
                    &frame.exchange_id,
                    &frame.frame_index,
                    &dir,
                    &op,
                    &fin,
                    &frame.payload_raw,
                    &frame.payload_text,
                    &modified,
                    &dropped,
                    &frame.actor_name,
                    &kind,
                    &valid_task,
                    &frame.created_at_ms,
                ],
            )
            .map_err(map_pg)?;
            let mut saved = frame.clone();
            saved.task_id = valid_task;
            Ok(saved)
        })
    }

    fn list_ws_frames(&self, project_id: &str, exchange_id: &str) -> StoreResult<Vec<WsFrameRecord>> {
        self.with_client(|c| {
            let rows = c
                .query(
                    "SELECT id, project_id, exchange_id, frame_index, direction, opcode, fin,
                            payload_raw, payload_text, modified, dropped, actor_name, actor_kind, task_id, created_at_ms
                     FROM ws_frames WHERE project_id = $1 AND exchange_id = $2 ORDER BY frame_index ASC",
                    &[&project_id, &exchange_id],
                )
                .map_err(map_pg)?;
            Ok(rows
                .into_iter()
                .map(|r| {
                    let raw: Vec<u8> = r.get(7);
                    WsFrameRecord {
                        id: r.get(0),
                        project_id: r.get(1),
                        exchange_id: r.get(2),
                        frame_index: r.get(3),
                        direction: WsDirection::parse(&r.get::<_, String>(4)),
                        opcode: r.get::<_, i32>(5) as u8,
                        fin: r.get::<_, i32>(6) != 0,
                        payload_base64: STANDARD.encode(&raw),
                        payload_raw: raw,
                        payload_text: r.get(8),
                        modified: r.get::<_, i32>(9) != 0,
                        dropped: r.get::<_, i32>(10) != 0,
                        actor_name: r.get(11),
                        actor_kind: ActorKind::parse(&r.get::<_, String>(12)),
                        task_id: r.get(13),
                        created_at_ms: r.get(14),
                    }
                })
                .collect())
        })
    }

    fn create_replay_session(&self, session: &ReplaySession) -> StoreResult<ReplaySession> {
        self.with_client(|c| {
            let valid_task = sanitize_task_pg(c, &session.project_id, session.task_id.as_deref());
            let port = session.target_port as i32;
            let tls = bool_i32(session.use_tls);
            let acl = bool_i32(session.auto_content_length);
            let kind = session.actor_kind.as_str();
            c.execute(
                "INSERT INTO replay_sessions (
                    id, project_id, name, target_host, target_port, use_tls, raw_request,
                    auto_content_length, source_exchange_id, actor_name, actor_kind, task_id, created_at_ms, updated_at_ms
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
                &[
                    &session.id,
                    &session.project_id,
                    &session.name,
                    &session.target_host,
                    &port,
                    &tls,
                    &session.raw_request,
                    &acl,
                    &session.source_exchange_id,
                    &session.actor_name,
                    &kind,
                    &valid_task,
                    &session.created_at_ms,
                    &session.updated_at_ms,
                ],
            )
            .map_err(map_pg)?;
            let mut s = session.clone();
            s.task_id = valid_task;
            Ok(s)
        })
    }

    fn update_replay_session(&self, session: &ReplaySession) -> StoreResult<ReplaySession> {
        self.with_client(|c| {
            let valid_task = sanitize_task_pg(c, &session.project_id, session.task_id.as_deref());
            let port = session.target_port as i32;
            let tls = bool_i32(session.use_tls);
            let acl = bool_i32(session.auto_content_length);
            let updated = now_ms();
            let n = c
                .execute(
                    "UPDATE replay_sessions
                     SET name = $1, target_host = $2, target_port = $3, use_tls = $4,
                         raw_request = $5, auto_content_length = $6, task_id = $7, updated_at_ms = $8
                     WHERE id = $9 AND project_id = $10",
                    &[
                        &session.name,
                        &session.target_host,
                        &port,
                        &tls,
                        &session.raw_request,
                        &acl,
                        &valid_task,
                        &updated,
                        &session.id,
                        &session.project_id,
                    ],
                )
                .map_err(map_pg)?;
            if n == 0 {
                return Err(StoreError::NotFound(format!("replay session {}", session.id)));
            }
            let mut s = session.clone();
            s.task_id = valid_task;
            s.updated_at_ms = updated;
            Ok(s)
        })
    }

    fn get_replay_session(&self, project_id: &str, session_id: &str) -> StoreResult<Option<ReplaySession>> {
        self.with_client(|c| {
            let row = c
                .query_opt(
                    "SELECT id, project_id, name, target_host, target_port, use_tls, raw_request,
                            auto_content_length, source_exchange_id, actor_name, actor_kind, task_id, created_at_ms, updated_at_ms
                     FROM replay_sessions WHERE id = $1 AND project_id = $2",
                    &[&session_id, &project_id],
                )
                .map_err(map_pg)?;
            Ok(row.map(pg_row_replay_session))
        })
    }

    fn list_replay_sessions(&self, project_id: &str) -> StoreResult<Vec<ReplaySession>> {
        self.with_client(|c| {
            let rows = c
                .query(
                    "SELECT id, project_id, name, target_host, target_port, use_tls, raw_request,
                            auto_content_length, source_exchange_id, actor_name, actor_kind, task_id, created_at_ms, updated_at_ms
                     FROM replay_sessions WHERE project_id = $1 ORDER BY updated_at_ms DESC",
                    &[&project_id],
                )
                .map_err(map_pg)?;
            Ok(rows.into_iter().map(pg_row_replay_session).collect())
        })
    }

    fn delete_replay_session(&self, project_id: &str, session_id: &str) -> StoreResult<()> {
        self.with_client(|c| {
            c.execute(
                "DELETE FROM replay_sessions WHERE id = $1 AND project_id = $2",
                &[&session_id, &project_id],
            )
            .map_err(map_pg)?;
            Ok(())
        })
    }

    fn insert_replay_entry(&self, entry: &ReplayEntry) -> StoreResult<ReplayEntry> {
        self.with_client(|c| {
            let valid_task = sanitize_task_pg(c, &entry.project_id, entry.task_id.as_deref());
            let req_bytes = STANDARD
                .decode(&entry.raw_request_base64)
                .unwrap_or_else(|_| entry.raw_request_text.as_bytes().to_vec());
            let resp_bytes = STANDARD
                .decode(&entry.raw_response_base64)
                .unwrap_or_else(|_| entry.raw_response_text.as_bytes().to_vec());
            let status = entry.status_code.map(|s| s as i32);
            let kind = entry.actor_kind.as_str();
            c.execute(
                "INSERT INTO replay_entries (
                    id, project_id, session_id, exchange_id, raw_request, raw_response,
                    status_code, duration_ms, actor_name, actor_kind, task_id, created_at_ms
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
                &[
                    &entry.id,
                    &entry.project_id,
                    &entry.session_id,
                    &entry.exchange_id,
                    &req_bytes,
                    &resp_bytes,
                    &status,
                    &entry.duration_ms,
                    &entry.actor_name,
                    &kind,
                    &valid_task,
                    &entry.created_at_ms,
                ],
            )
            .map_err(map_pg)?;
            let mut e = entry.clone();
            e.task_id = valid_task;
            Ok(e)
        })
    }

    fn list_replay_entries(&self, project_id: &str, session_id: &str) -> StoreResult<Vec<ReplayEntry>> {
        self.with_client(|c| {
            let rows = c
                .query(
                    "SELECT id, project_id, session_id, exchange_id, raw_request, raw_response,
                            status_code, duration_ms, actor_name, actor_kind, task_id, created_at_ms
                     FROM replay_entries WHERE project_id = $1 AND session_id = $2 ORDER BY created_at_ms DESC",
                    &[&project_id, &session_id],
                )
                .map_err(map_pg)?;
            Ok(rows
                .into_iter()
                .map(|r| {
                    let req: Vec<u8> = r.get(4);
                    let resp: Vec<u8> = r.get(5);
                    ReplayEntry {
                        id: r.get(0),
                        project_id: r.get(1),
                        session_id: r.get(2),
                        exchange_id: r.get(3),
                        raw_request_text: String::from_utf8_lossy(&req).to_string(),
                        raw_response_text: String::from_utf8_lossy(&resp).to_string(),
                        raw_request_base64: STANDARD.encode(&req),
                        raw_response_base64: STANDARD.encode(&resp),
                        status_code: r.get::<_, Option<i32>>(6).map(|s| s as u16),
                        duration_ms: r.get(7),
                        actor_name: r.get(8),
                        actor_kind: ActorKind::parse(&r.get::<_, String>(9)),
                        task_id: r.get(10),
                        created_at_ms: r.get(11),
                    }
                })
                .collect())
        })
    }

    fn upsert_scope_rule(&self, rule: &ScopeRule, created_by: &str) -> StoreResult<ScopeRule> {
        self.with_client(|c| {
            let rtype = rule.rule_type.as_str();
            let scheme = rule.scheme.as_deref().unwrap_or("");
            let port = rule.port.map(|p| p as i32);
            let path_pat = rule.path_pattern.as_deref().unwrap_or("");
            let is_regex = bool_i32(rule.is_regex);
            let enabled = bool_i32(rule.enabled);
            let ts = now_ms();
            c.execute(
                "INSERT INTO scope_rules (
                    id, project_id, rule_type, scheme, host_pattern, port, path_pattern,
                    is_regex, enabled, priority, created_by, created_at_ms
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
                 ON CONFLICT(id) DO UPDATE SET
                    rule_type = EXCLUDED.rule_type,
                    scheme = EXCLUDED.scheme,
                    host_pattern = EXCLUDED.host_pattern,
                    port = EXCLUDED.port,
                    path_pattern = EXCLUDED.path_pattern,
                    is_regex = EXCLUDED.is_regex,
                    enabled = EXCLUDED.enabled,
                    priority = EXCLUDED.priority",
                &[
                    &rule.id,
                    &rule.project_id,
                    &rtype,
                    &scheme,
                    &rule.host_pattern,
                    &port,
                    &path_pat,
                    &is_regex,
                    &enabled,
                    &rule.priority,
                    &created_by,
                    &ts,
                ],
            )
            .map_err(map_pg)?;
            Ok(rule.clone())
        })
    }

    fn list_scope_rules(&self, project_id: &str) -> StoreResult<Vec<ScopeRule>> {
        self.with_client(|c| {
            let rows = c
                .query(
                    "SELECT id, project_id, rule_type, scheme, host_pattern, port, path_pattern, is_regex, enabled, priority
                     FROM scope_rules WHERE project_id = $1 ORDER BY priority ASC, created_at_ms ASC",
                    &[&project_id],
                )
                .map_err(map_pg)?;
            Ok(rows
                .into_iter()
                .map(|r| {
                    let scheme: String = r.get(3);
                    let path_pat: String = r.get(6);
                    ScopeRule {
                        id: r.get(0),
                        project_id: r.get(1),
                        rule_type: ScopeRuleType::parse(&r.get::<_, String>(2)),
                        scheme: if scheme.is_empty() { None } else { Some(scheme) },
                        host_pattern: r.get(4),
                        port: r.get::<_, Option<i32>>(5).map(|p| p as u16),
                        path_pattern: if path_pat.is_empty() { None } else { Some(path_pat) },
                        is_regex: r.get::<_, i32>(7) != 0,
                        enabled: r.get::<_, i32>(8) != 0,
                        priority: r.get(9),
                    }
                })
                .collect())
        })
    }

    fn delete_scope_rule(&self, project_id: &str, rule_id: &str) -> StoreResult<()> {
        self.with_client(|c| {
            c.execute(
                "DELETE FROM scope_rules WHERE id = $1 AND project_id = $2",
                &[&rule_id, &project_id],
            )
            .map_err(map_pg)?;
            Ok(())
        })
    }

    fn upsert_rewrite_rule(&self, rule: &RewriteRule, created_by: &str) -> StoreResult<RewriteRule> {
        self.with_client(|c| {
            let dir = rule.direction.as_str();
            let target = rule.target.as_str();
            let is_regex = bool_i32(rule.is_regex);
            let enabled = bool_i32(rule.enabled);
            let ts = now_ms();
            c.execute(
                "INSERT INTO rewrite_rules (
                    id, project_id, name, direction, target, match_pattern, replace_value,
                    is_regex, enabled, priority, created_by, created_at_ms
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
                 ON CONFLICT(id) DO UPDATE SET
                    name = EXCLUDED.name,
                    direction = EXCLUDED.direction,
                    target = EXCLUDED.target,
                    match_pattern = EXCLUDED.match_pattern,
                    replace_value = EXCLUDED.replace_value,
                    is_regex = EXCLUDED.is_regex,
                    enabled = EXCLUDED.enabled,
                    priority = EXCLUDED.priority",
                &[
                    &rule.id,
                    &rule.project_id,
                    &rule.name,
                    &dir,
                    &target,
                    &rule.match_pattern,
                    &rule.replace_value,
                    &is_regex,
                    &enabled,
                    &rule.priority,
                    &created_by,
                    &ts,
                ],
            )
            .map_err(map_pg)?;
            Ok(rule.clone())
        })
    }

    fn list_rewrite_rules(&self, project_id: &str) -> StoreResult<Vec<RewriteRule>> {
        self.with_client(|c| {
            let rows = c
                .query(
                    "SELECT id, project_id, name, direction, target, match_pattern, replace_value, is_regex, enabled, priority
                     FROM rewrite_rules WHERE project_id = $1 ORDER BY priority ASC, created_at_ms ASC",
                    &[&project_id],
                )
                .map_err(map_pg)?;
            Ok(rows
                .into_iter()
                .map(|r| RewriteRule {
                    id: r.get(0),
                    project_id: r.get(1),
                    name: r.get(2),
                    direction: RewriteDirection::parse(&r.get::<_, String>(3)),
                    target: RewriteTarget::parse(&r.get::<_, String>(4)),
                    match_pattern: r.get(5),
                    replace_value: r.get(6),
                    is_regex: r.get::<_, i32>(7) != 0,
                    enabled: r.get::<_, i32>(8) != 0,
                    priority: r.get(9),
                })
                .collect())
        })
    }

    fn delete_rewrite_rule(&self, project_id: &str, rule_id: &str) -> StoreResult<()> {
        self.with_client(|c| {
            c.execute(
                "DELETE FROM rewrite_rules WHERE id = $1 AND project_id = $2",
                &[&rule_id, &project_id],
            )
            .map_err(map_pg)?;
            Ok(())
        })
    }

    fn insert_fuzz_job(&self, job: &FuzzJobRecord) -> StoreResult<FuzzJobRecord> {
        self.with_client(|c| {
            let valid_task = sanitize_task_pg(c, &job.project_id, job.task_id.as_deref());
            let sets_json = serde_json::to_string(&job.payload_sets).unwrap_or_else(|_| "[]".into());
            let port = job.target_port as i32;
            let tls = bool_i32(job.use_tls);
            let mode = job.attack_mode.as_str();
            let conc = job.concurrency as i32;
            let delay = job.delay_ms as i64;
            let acl = bool_i32(job.auto_content_length);
            let kind = job.actor_kind.as_str();
            c.execute(
                "INSERT INTO fuzz_jobs (
                    id, project_id, name, target_host, target_port, use_tls, attack_mode,
                    template_raw, payload_sets_json, grep_pattern, concurrency, delay_ms,
                    auto_content_length, status, total_requests, completed_requests,
                    actor_name, actor_kind, task_id, created_at_ms, finished_at_ms
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)",
                &[
                    &job.id,
                    &job.project_id,
                    &job.name,
                    &job.target_host,
                    &port,
                    &tls,
                    &mode,
                    &job.template_raw,
                    &sets_json,
                    &job.grep_pattern,
                    &conc,
                    &delay,
                    &acl,
                    &job.status,
                    &job.total_requests,
                    &job.completed_requests,
                    &job.actor_name,
                    &kind,
                    &valid_task,
                    &job.created_at_ms,
                    &job.finished_at_ms,
                ],
            )
            .map_err(map_pg)?;
            let mut j = job.clone();
            j.task_id = valid_task;
            Ok(j)
        })
    }

    fn update_fuzz_job_progress(
        &self,
        project_id: &str,
        job_id: &str,
        status: &str,
        completed: i64,
        finished_at_ms: Option<i64>,
    ) -> StoreResult<()> {
        self.with_client(|c| {
            c.execute(
                "UPDATE fuzz_jobs SET status = $1, completed_requests = $2, finished_at_ms = $3
                 WHERE id = $4 AND project_id = $5",
                &[&status, &completed, &finished_at_ms, &job_id, &project_id],
            )
            .map_err(map_pg)?;
            Ok(())
        })
    }

    fn get_fuzz_job(&self, project_id: &str, job_id: &str) -> StoreResult<Option<FuzzJobRecord>> {
        self.with_client(|c| {
            let row = c
                .query_opt(
                    "SELECT id, project_id, name, target_host, target_port, use_tls, attack_mode,
                            template_raw, payload_sets_json, grep_pattern, concurrency, delay_ms,
                            auto_content_length, status, total_requests, completed_requests,
                            actor_name, actor_kind, task_id, created_at_ms, finished_at_ms
                     FROM fuzz_jobs WHERE id = $1 AND project_id = $2",
                    &[&job_id, &project_id],
                )
                .map_err(map_pg)?;
            Ok(row.map(pg_row_fuzz_job))
        })
    }

    fn list_fuzz_jobs(&self, project_id: &str) -> StoreResult<Vec<FuzzJobRecord>> {
        self.with_client(|c| {
            let rows = c
                .query(
                    "SELECT id, project_id, name, target_host, target_port, use_tls, attack_mode,
                            template_raw, payload_sets_json, grep_pattern, concurrency, delay_ms,
                            auto_content_length, status, total_requests, completed_requests,
                            actor_name, actor_kind, task_id, created_at_ms, finished_at_ms
                     FROM fuzz_jobs WHERE project_id = $1 ORDER BY created_at_ms DESC",
                    &[&project_id],
                )
                .map_err(map_pg)?;
            Ok(rows.into_iter().map(pg_row_fuzz_job).collect())
        })
    }

    fn insert_fuzz_result(&self, res: &FuzzResultRecord) -> StoreResult<FuzzResultRecord> {
        self.with_client(|c| {
            let payloads_json = serde_json::to_string(&res.payloads).unwrap_or_else(|_| "[]".into());
            let status = res.status_code.map(|s| s as i32);
            let grep = bool_i32(res.grep_matched);
            c.execute(
                "INSERT INTO fuzz_results (
                    id, project_id, job_id, exchange_id, iteration, payloads_json,
                    status_code, resp_len, word_count, line_count, duration_ms, grep_matched, error_text, created_at_ms
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
                &[
                    &res.id,
                    &res.project_id,
                    &res.job_id,
                    &res.exchange_id,
                    &res.iteration,
                    &payloads_json,
                    &status,
                    &res.resp_len,
                    &res.word_count,
                    &res.line_count,
                    &res.duration_ms,
                    &grep,
                    &res.error_text,
                    &res.created_at_ms,
                ],
            )
            .map_err(map_pg)?;
            Ok(res.clone())
        })
    }

    fn list_fuzz_results(&self, project_id: &str, job_id: &str) -> StoreResult<Vec<FuzzResultRecord>> {
        self.with_client(|c| {
            let rows = c
                .query(
                    "SELECT id, project_id, job_id, exchange_id, iteration, payloads_json,
                            status_code, resp_len, word_count, line_count, duration_ms, grep_matched, error_text, created_at_ms
                     FROM fuzz_results WHERE project_id = $1 AND job_id = $2 ORDER BY iteration ASC",
                    &[&project_id, &job_id],
                )
                .map_err(map_pg)?;
            Ok(rows
                .into_iter()
                .map(|r| {
                    let payloads_s: String = r.get(5);
                    FuzzResultRecord {
                        id: r.get(0),
                        project_id: r.get(1),
                        job_id: r.get(2),
                        exchange_id: r.get(3),
                        iteration: r.get(4),
                        payloads: serde_json::from_str(&payloads_s).unwrap_or_default(),
                        status_code: r.get::<_, Option<i32>>(6).map(|s| s as u16),
                        resp_len: r.get(7),
                        word_count: r.get(8),
                        line_count: r.get(9),
                        duration_ms: r.get(10),
                        grep_matched: r.get::<_, i32>(11) != 0,
                        error_text: r.get(12),
                        created_at_ms: r.get(13),
                    }
                })
                .collect())
        })
    }

    fn insert_finding(&self, finding: &FindingRecord) -> StoreResult<FindingRecord> {
        self.with_client(|c| {
            let valid_task = sanitize_task_pg(c, &finding.project_id, finding.task_id.as_deref());
            let kind = finding.actor_kind.as_str();
            c.execute(
                "INSERT INTO findings (
                    id, project_id, exchange_id, rule_id, title, severity, category, confidence,
                    description, evidence, remediation, status, actor_name, actor_kind, task_id, created_at_ms
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
                &[
                    &finding.id,
                    &finding.project_id,
                    &finding.exchange_id,
                    &finding.rule_id,
                    &finding.title,
                    &finding.severity,
                    &finding.category,
                    &finding.confidence,
                    &finding.description,
                    &finding.evidence,
                    &finding.remediation,
                    &finding.status,
                    &finding.actor_name,
                    &kind,
                    &valid_task,
                    &finding.created_at_ms,
                ],
            )
            .map_err(map_pg)?;
            let mut f = finding.clone();
            f.task_id = valid_task;
            Ok(f)
        })
    }

    fn list_findings(&self, project_id: &str) -> StoreResult<Vec<FindingRecord>> {
        self.with_client(|c| {
            let rows = c
                .query(
                    "SELECT id, project_id, exchange_id, rule_id, title, severity, category, confidence,
                            description, evidence, remediation, status, actor_name, actor_kind, task_id, created_at_ms
                     FROM findings WHERE project_id = $1 ORDER BY created_at_ms DESC",
                    &[&project_id],
                )
                .map_err(map_pg)?;
            Ok(rows
                .into_iter()
                .map(|r| FindingRecord {
                    id: r.get(0),
                    project_id: r.get(1),
                    exchange_id: r.get(2),
                    rule_id: r.get(3),
                    title: r.get(4),
                    severity: r.get(5),
                    category: r.get(6),
                    confidence: r.get(7),
                    description: r.get(8),
                    evidence: r.get(9),
                    remediation: r.get(10),
                    status: r.get(11),
                    actor_name: r.get(12),
                    actor_kind: ActorKind::parse(&r.get::<_, String>(13)),
                    task_id: r.get(14),
                    created_at_ms: r.get(15),
                })
                .collect())
        })
    }

    fn list_site_map_findings_page(&self, project_id: &str, scheme: &str, host: &str, port: u16, path_prefix: &str, before: Option<(i64, &str)>, limit: usize) -> StoreResult<Vec<FindingRecord>> {
        self.with_client(|c| {
            let mut cursor = before.map(|(time, id)| (time, id.to_string()));
            let mut result = Vec::new();
            let limit = limit.clamp(1, 250);
            while result.len() < limit {
                let timestamp = cursor.as_ref().map(|value| value.0);
                let id = cursor.as_ref().map(|value| value.1.as_str());
                let rows = c.query(
                    "SELECT f.id, f.project_id, f.exchange_id, f.rule_id, f.title, f.severity,
                            f.category, f.confidence, f.description, f.evidence, f.remediation,
                            f.status, f.actor_name, f.actor_kind, f.task_id, f.created_at_ms, e.path
                     FROM findings f JOIN exchanges e ON e.id = f.exchange_id AND e.project_id = f.project_id
                     WHERE f.project_id = $1 AND lower(e.scheme) = lower($2)
                       AND lower(e.host) = lower($3) AND e.port = $4
                       AND ($5::bigint IS NULL OR f.created_at_ms < $5
                            OR (f.created_at_ms = $5 AND f.id < $6))
                     ORDER BY f.created_at_ms DESC, f.id DESC LIMIT $7",
                    &[&project_id, &scheme, &host, &i32::from(port), &timestamp, &id, &512_i64],
                ).map_err(map_pg)?;
                let batch_len = rows.len();
                for row in rows {
                    let path: String = row.get(16);
                    let finding = FindingRecord {
                        id: row.get(0), project_id: row.get(1), exchange_id: row.get(2),
                        rule_id: row.get(3), title: row.get(4), severity: row.get(5),
                        category: row.get(6), confidence: row.get(7), description: row.get(8),
                        evidence: row.get(9), remediation: row.get(10), status: row.get(11),
                        actor_name: row.get(12), actor_kind: ActorKind::parse(&row.get::<_, String>(13)),
                        task_id: row.get(14), created_at_ms: row.get(15),
                    };
                    cursor = Some((finding.created_at_ms, finding.id.clone()));
                    if spidertron_core::sitemap::path_matches_prefix(&path, path_prefix) {
                        result.push(finding);
                        if result.len() == limit { break; }
                    }
                }
                if batch_len < 512 { break; }
            }
            Ok(result)
        })
    }

    fn update_finding_status(&self, project_id: &str, finding_id: &str, status: &str) -> StoreResult<()> {
        self.with_client(|c| {
            c.execute(
                "UPDATE findings SET status = $1 WHERE id = $2 AND project_id = $3",
                &[&status, &finding_id, &project_id],
            )
            .map_err(map_pg)?;
            Ok(())
        })
    }

    fn finding_exists(&self, project_id: &str, exchange_id: &str, rule_id: &str) -> StoreResult<bool> {
        self.with_client(|c| {
            let cnt: i64 = c
                .query_one(
                    "SELECT COUNT(*) FROM findings WHERE project_id = $1 AND exchange_id = $2 AND rule_id = $3",
                    &[&project_id, &exchange_id, &rule_id],
                )
                .map_err(map_pg)?
                .get(0);
            Ok(cnt > 0)
        })
    }

    fn record_action(&self, action: &ActionRecord) -> StoreResult<ActionRecord> {
        self.with_client(|c| {
            let valid_task = sanitize_task_pg(c, &action.project_id, action.task_id.as_deref());
            let details_json = serde_json::to_string(&action.details).unwrap_or_else(|_| "{}".into());
            let kind = action.actor_kind.as_str();
            c.execute(
                "INSERT INTO actions (
                    id, project_id, actor_name, actor_kind, action_type, task_id,
                    target_type, target_id, summary, details_json, created_at_ms
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
                &[
                    &action.id,
                    &action.project_id,
                    &action.actor_name,
                    &kind,
                    &action.action_type,
                    &valid_task,
                    &action.target_type,
                    &action.target_id,
                    &action.summary,
                    &details_json,
                    &action.created_at_ms,
                ],
            )
            .map_err(map_pg)?;
            let mut a = action.clone();
            a.task_id = valid_task;
            Ok(a)
        })
    }

    fn list_actions(&self, project_id: &str, filter: &ActionFilter) -> StoreResult<Vec<ActionRecord>> {
        self.with_client(|c| {
            let limit = if filter.limit == 0 { 200 } else { filter.limit.min(2000) };
            let rows = c
                .query(
                    "SELECT id, project_id, actor_name, actor_kind, action_type, task_id,
                            target_type, target_id, summary, details_json, created_at_ms
                     FROM actions WHERE project_id = $1 ORDER BY created_at_ms DESC",
                    &[&project_id],
                )
                .map_err(map_pg)?;

            let mut out = Vec::new();
            for r in rows {
                let details_s: String = r.get(9);
                let act = ActionRecord {
                    id: r.get(0),
                    project_id: r.get(1),
                    actor_name: r.get(2),
                    actor_kind: ActorKind::parse(&r.get::<_, String>(3)),
                    action_type: r.get(4),
                    task_id: r.get(5),
                    target_type: r.get(6),
                    target_id: r.get(7),
                    summary: r.get(8),
                    details: serde_json::from_str(&details_s).unwrap_or(serde_json::json!({})),
                    created_at_ms: r.get(10),
                };
                if let Some(ref actor) = filter.actor_name {
                    if !actor.is_empty() && !act.actor_name.eq_ignore_ascii_case(actor) {
                        continue;
                    }
                }
                if let Some(ref kind) = filter.action_type {
                    if !kind.is_empty() && !act.action_type.eq_ignore_ascii_case(kind) {
                        continue;
                    }
                }
                if let Some(ref tid) = filter.task_id {
                    if !tid.is_empty() && act.task_id.as_deref() != Some(tid.as_str()) {
                        continue;
                    }
                }
                out.push(act);
                if out.len() >= limit {
                    break;
                }
            }
            Ok(out)
        })
    }
}

fn pg_row_project(r: Row) -> Project {
    Project {
        id: r.get(0),
        name: r.get(1),
        description: r.get(2),
        created_by: r.get(3),
        created_at_ms: r.get(4),
        updated_at_ms: r.get(5),
    }
}

fn pg_row_task(r: Row) -> TaskRecord {
    TaskRecord {
        id: r.get(0),
        project_id: r.get(1),
        title: r.get(2),
        description: r.get(3),
        status: r.get(4),
        assignee: r.get(5),
        external_ref: r.get(6),
        created_by: r.get(7),
        created_at_ms: r.get(8),
        updated_at_ms: r.get(9),
    }
}

fn pg_row_exchange_summary(r: &Row) -> ExchangeSummary {
    let tags_s: String = r.get(24);
    ExchangeSummary {
        id: r.get(0),
        project_id: r.get(1),
        sequence_num: r.get(2),
        scheme: r.get(3),
        host: r.get(4),
        port: r.get::<_, i32>(5) as u16,
        method: r.get(6),
        path: r.get(7),
        query: r.get(8),
        http_version: r.get(9),
        status_code: r.get::<_, Option<i32>>(10).map(|c| c as u16),
        content_type: r.get(11),
        req_len: r.get(12),
        resp_len: r.get(13),
        duration_ms: r.get(14),
        source: TrafficSource::parse(&r.get::<_, String>(15)),
        actor_name: r.get(16),
        actor_kind: ActorKind::parse(&r.get::<_, String>(17)),
        task_id: r.get(18),
        parent_exchange_id: r.get(19),
        in_scope: r.get::<_, i32>(20) != 0,
        intercepted: r.get::<_, i32>(21) != 0,
        modified: r.get::<_, i32>(22) != 0,
        is_websocket: r.get::<_, i32>(23) != 0,
        tags: serde_json::from_str(&tags_s).unwrap_or_default(),
        notes: r.get(25),
        error_text: r.get(26),
        created_at_ms: r.get(27),
        attempt_state: r.get(28),
        failure_stage: r.get(29),
        transforms: serde_json::from_str(&r.get::<_, String>(30)).unwrap_or_default(),
        truncated: r.get::<_, i32>(31) != 0,
    }
}

fn pg_row_replay_session(r: Row) -> ReplaySession {
    let raw: Vec<u8> = r.get(6);
    let raw_b64 = STANDARD.encode(&raw);
    ReplaySession {
        id: r.get(0),
        project_id: r.get(1),
        name: r.get(2),
        target_host: r.get(3),
        target_port: r.get::<_, i32>(4) as u16,
        use_tls: r.get::<_, i32>(5) != 0,
        raw_request_base64: raw_b64,
        raw_request_text: String::from_utf8_lossy(&raw).to_string(),
        raw_request: raw,
        auto_content_length: r.get::<_, i32>(7) != 0,
        source_exchange_id: r.get(8),
        actor_name: r.get(9),
        actor_kind: ActorKind::parse(&r.get::<_, String>(10)),
        task_id: r.get(11),
        created_at_ms: r.get(12),
        updated_at_ms: r.get(13),
    }
}

fn pg_row_fuzz_job(r: Row) -> FuzzJobRecord {
    let tpl: Vec<u8> = r.get(7);
    let sets_s: String = r.get(8);
    FuzzJobRecord {
        id: r.get(0),
        project_id: r.get(1),
        name: r.get(2),
        target_host: r.get(3),
        target_port: r.get::<_, i32>(4) as u16,
        use_tls: r.get::<_, i32>(5) != 0,
        attack_mode: AttackMode::parse(&r.get::<_, String>(6)),
        template_text: String::from_utf8_lossy(&tpl).to_string(),
        template_raw: tpl,
        payload_sets: serde_json::from_str(&sets_s).unwrap_or_default(),
        grep_pattern: r.get(9),
        concurrency: r.get::<_, i32>(10) as u32,
        delay_ms: r.get::<_, i64>(11) as u64,
        auto_content_length: r.get::<_, i32>(12) != 0,
        status: r.get(13),
        total_requests: r.get(14),
        completed_requests: r.get(15),
        actor_name: r.get(16),
        actor_kind: ActorKind::parse(&r.get::<_, String>(17)),
        task_id: r.get(18),
        created_at_ms: r.get(19),
        finished_at_ms: r.get(20),
    }
}

fn pg_matches_filter(
    s: &ExchangeSummary,
    req_raw: &[u8],
    resp_raw: &[u8],
    f: &ExchangeFilter,
    regex_search: Option<&Regex>,
    substr_search: Option<&str>,
) -> bool {
    if f.in_scope_only && !s.in_scope {
        return false;
    }
    if f.websockets_only && !s.is_websocket {
        return false;
    }
    if let Some(ref scheme) = f.scheme {
        if !scheme.is_empty() && !s.scheme.eq_ignore_ascii_case(scheme) {
            return false;
        }
    }
    if let Some(ref host_exact) = f.host_exact {
        if !host_exact.is_empty() && !s.host.eq_ignore_ascii_case(host_exact) {
            return false;
        }
    }
    if let Some(port) = f.port {
        if s.port != port {
            return false;
        }
    }
    if let Some(ref host) = f.host {
        if !host.is_empty() && !s.host.to_ascii_lowercase().contains(&host.to_ascii_lowercase()) {
            return false;
        }
    }
    if let Some(ref method) = f.method {
        if !method.is_empty() && !s.method.eq_ignore_ascii_case(method) {
            return false;
        }
    }
    if let Some(ref path) = f.path_contains {
        if !path.is_empty() && !s.path.to_ascii_lowercase().contains(&path.to_ascii_lowercase()) {
            return false;
        }
    }
    if let Some(ref prefix) = f.path_prefix {
        if !prefix.is_empty() && !spidertron_core::sitemap::path_matches_prefix(&s.path, prefix) {
            return false;
        }
    }
    if let Some(min) = f.status_min {
        if s.status_code.map(|c| c < min).unwrap_or(true) {
            return false;
        }
    }
    if let Some(max) = f.status_max {
        if s.status_code.map(|c| c > max).unwrap_or(true) {
            return false;
        }
    }
    if let Some(ref ct) = f.content_type {
        if !ct.is_empty()
            && !s
                .content_type
                .to_ascii_lowercase()
                .contains(&ct.to_ascii_lowercase())
        {
            return false;
        }
    }
    if let Some(ref src) = f.source {
        if !src.is_empty() && !s.source.as_str().eq_ignore_ascii_case(src) {
            return false;
        }
    }
    if let Some(ref actor) = f.actor_name {
        if !actor.is_empty() && !s.actor_name.eq_ignore_ascii_case(actor) {
            return false;
        }
    }
    if let Some(ref tid) = f.task_id {
        if !tid.is_empty() && s.task_id.as_deref() != Some(tid.as_str()) {
            return false;
        }
    }
    if let Some(re) = regex_search {
        let req_str = String::from_utf8_lossy(req_raw);
        let resp_str = String::from_utf8_lossy(resp_raw);
        if !re.is_match(&req_str) && !re.is_match(&resp_str) {
            return false;
        }
    } else if let Some(needle) = substr_search {
        let req_str = String::from_utf8_lossy(req_raw).to_ascii_lowercase();
        let resp_str = String::from_utf8_lossy(resp_raw).to_ascii_lowercase();
        if !req_str.contains(needle) && !resp_str.contains(needle) {
            return false;
        }
    }
    true
}
