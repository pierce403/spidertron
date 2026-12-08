use crate::models::*;
use crate::schema::{exchange_upgrade_columns, migration_statements, SqlDialect};
use crate::traits::{ProjectStore, StoreError, StoreResult};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rusqlite::{params, Connection, OptionalExtension};
use spidertron_core::attribution::{new_id, now_ms, ActorKind, AttributionBasis, TrafficSource};
use spidertron_core::fuzzer::AttackMode;
use spidertron_core::http::RawHeader;
use spidertron_core::rewrite::{RewriteDirection, RewriteRule, RewriteTarget};
use spidertron_core::scope::{ScopeRule, ScopeRuleType};
use spidertron_core::ws::WsDirection;
use std::path::Path;
use std::sync::Mutex;

pub struct SqliteStore {
    conn: Mutex<Connection>,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| StoreError::Db(e.to_string()))?;
            }
        }
        let conn = Connection::open(path).map_err(map_db)?;
        Self::init_conn(conn)
    }

    pub fn open_in_memory() -> StoreResult<Self> {
        let conn = Connection::open_in_memory().map_err(map_db)?;
        Self::init_conn(conn)
    }

    fn init_conn(conn: Connection) -> StoreResult<Self> {
        Self::init_conn_with(conn, true)
    }

    /// `wire_columns_last` is false only in tests that need a file in the earlier layout.
    fn init_conn_with(conn: Connection, wire_columns_last: bool) -> StoreResult<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(map_db)?;

        for stmt in migration_statements(SqlDialect::Sqlite) {
            conn.execute(&stmt, []).map_err(map_db)?;
        }

        // Idempotent additive column upgrades for pre-PAR-01 SQLite files.
        let existing_cols: std::collections::HashSet<String> = {
            let mut stmt = conn
                .prepare("PRAGMA table_info(exchanges)")
                .map_err(map_db)?;
            let cols = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(map_db)?
                .collect::<Result<std::collections::HashSet<_>, _>>()
                .map_err(map_db)?;
            cols
        };
        for (col_name, col_def) in exchange_upgrade_columns(SqlDialect::Sqlite) {
            if !existing_cols.contains(col_name) {
                let alter = format!("ALTER TABLE exchanges ADD COLUMN {col_name} {col_def}");
                conn.execute(&alter, []).map_err(map_db)?;
            }
        }

        if wire_columns_last {
            // The earlier layout only makes listings slow, so a failure here is not fatal.
            if let Err(error) = move_wire_columns_last(&conn) {
                let error = error.to_string();
                let reason = error.lines().next().unwrap_or_default();
                report(format_args!("exchanges table left in its earlier layout: {reason}"));
            }
        }

        let tx = conn.unchecked_transaction().map_err(map_db)?;
        let has_timestamp: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('crawl_reports') WHERE name='created_at_ms')",
            [], |row| row.get(0),
        ).map_err(map_db)?;
        if !has_timestamp {
            tx.execute("ALTER TABLE crawl_reports ADD COLUMN created_at_ms BIGINT", []).map_err(map_db)?;
        }
        tx.execute("UPDATE crawl_reports SET created_at_ms=CASE WHEN json_valid(report_json)
            THEN CASE WHEN json_type(report_json,'$.created_at_ms')='integer' THEN json_extract(report_json,'$.created_at_ms') ELSE 0 END
            ELSE 0 END WHERE created_at_ms IS NULL", []).map_err(map_db)?;
        tx.execute(crate::schema::REPORT_RECENCY_INDEX, []).map_err(map_db)?;
        tx.commit().map_err(map_db)?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> StoreResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| StoreError::Db("sqlite mutex poisoned".into()))
    }

    fn project_summary_page(
        &self,
        project: &str,
        before: Option<i64>,
        status: Option<u16>,
        limit: usize,
    ) -> StoreResult<Vec<ExchangeSummary>> {
        let limit = limit.clamp(1, 1000) as i64;
        let status = status.map(i32::from);
        let sql = crate::history::project_summary_sql(
            SqlDialect::Sqlite,
            before.is_some(),
            status.is_some(),
        );
        let mut args: Vec<&dyn rusqlite::ToSql> = vec![&project, &limit];
        if let Some(ref n) = before {
            args.push(n);
        }
        if let Some(ref code) = status {
            args.push(code);
        }
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&sql).map_err(map_db)?;
        let rows = stmt
            .query_map(args.as_slice(), row_to_exchange_summary)
            .map_err(map_db)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_db)
    }
}

fn map_db(e: rusqlite::Error) -> StoreError {
    match e {
        rusqlite::Error::SqliteFailure(err, Some(msg))
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            StoreError::Conflict(msg)
        }
        other => StoreError::Db(other.to_string()),
    }
}

/// Writes a line to standard error, which may be closed.
fn report(message: std::fmt::Arguments<'_>) {
    // The test harness captures `eprintln!` and not a direct write.
    #[cfg(test)]
    eprintln!("spidertron-store: {message}");
    #[cfg(not(test))]
    {
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "spidertron-store: {message}");
    }
}

fn table_columns(conn: &Connection, table: &str) -> StoreResult<Vec<String>> {
    let mut statement = conn
        .prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")
        .map_err(map_db)?;
    let columns = statement
        .query_map([table], |row| row.get(0))
        .map_err(map_db)?
        .collect::<Result<Vec<String>, _>>()
        .map_err(map_db)?;
    Ok(columns)
}

fn is_wire_column(column: &String) -> bool {
    crate::schema::EXCHANGE_WIRE_COLUMNS.contains(&column.as_str())
}

/// Whether no wire column is declared before another kind of column.
fn wire_columns_are_last(columns: &[String]) -> bool {
    let first_wire = columns.iter().position(is_wire_column).unwrap_or(columns.len());
    columns[first_wire..].iter().all(is_wire_column)
}

/// Rebuilds `exchanges` in a project file that declares a wire column before another column,
/// and returns whether it did.
///
/// Every file created before the wire columns were declared last is in that state, and so is
/// a file that has just gained a column through `ALTER TABLE`. SQLite cannot move a column,
/// so this is its documented procedure for such changes: copy the rows into a table with the
/// current definition, drop the old table and rename the copy, in one transaction. Foreign
/// keys are not enforced meanwhile, because dropping the old table would otherwise delete or
/// clear the rows that refer to it.
fn move_wire_columns_last(conn: &Connection) -> StoreResult<bool> {
    let columns = table_columns(conn, "exchanges")?;
    if wire_columns_are_last(&columns) {
        return Ok(false);
    }
    let started = std::time::Instant::now();
    // This pragma does nothing inside a transaction, so it brackets the one below.
    conn.execute_batch("PRAGMA foreign_keys = OFF").map_err(map_db)?;
    let rebuilt = rebuild_exchanges(conn, &columns);
    let enforced = conn.execute_batch("PRAGMA foreign_keys = ON").map_err(map_db);
    let rows = rebuilt?;
    enforced?;
    let Some(rows) = rows else {
        return Ok(false);
    };
    // The copy went through the write-ahead log. Hand that space back now.
    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    report(format_args!("moved the message columns of {rows} exchanges in {} ms", started.elapsed().as_millis()));
    Ok(true)
}

/// Returns the number of rows copied, or `None` when the table has to stay as it is.
fn rebuild_exchanges(conn: &Connection, columns: &[String]) -> StoreResult<Option<i64>> {
    const COPY: &str = "exchanges_wire_columns_last";
    // Dropped without a commit, the transaction rolls back.
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate).map_err(map_db)?;
    tx.execute(&crate::schema::exchanges_table(SqlDialect::Sqlite, COPY), []).map_err(map_db)?;
    let current = table_columns(&tx, COPY)?;
    // A file from a later version can hold columns this version does not know. Copying the
    // known ones would lose the rest.
    let (mut theirs, mut ours) = (columns.to_vec(), current.clone());
    theirs.sort();
    ours.sort();
    if theirs != ours || !wire_columns_are_last(&current) {
        return Ok(None);
    }
    let violations = |tx: &rusqlite::Transaction<'_>| -> StoreResult<i64> {
        tx.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| row.get(0)).map_err(map_db)
    };
    let count = |tx: &rusqlite::Transaction<'_>| -> StoreResult<i64> {
        tx.query_row("SELECT COUNT(*) FROM exchanges", [], |row| row.get(0)).map_err(map_db)
    };
    let (violations_before, rows_before) = (violations(&tx)?, count(&tx)?);
    report(format_args!(
        "moving the message columns of {rows_before} exchanges to the end of their rows, once, so that listings stop reading message bodies"
    ));
    // The indexes are recreated below. Without them, taking rows out of the old table is
    // cheaper.
    let indexes = {
        let mut statement = tx
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'index' AND tbl_name = 'exchanges' AND sql IS NOT NULL")
            .map_err(map_db)?;
        let names = statement.query_map([], |row| row.get::<_, String>(0)).map_err(map_db)?;
        names.collect::<Result<Vec<_>, _>>().map_err(map_db)?
    };
    for index in indexes {
        tx.execute(&format!("DROP INDEX \"{index}\""), []).map_err(map_db)?;
    }
    // Rows leave the old table as they arrive in the new one, a few at a time, so the file
    // reuses their pages instead of growing to hold every message twice.
    let list = current.join(", ");
    let copy = format!("INSERT INTO {COPY} (rowid, {list}) SELECT rowid, {list} FROM exchanges WHERE rowid <= ?1 ORDER BY rowid");
    loop {
        let last: Option<i64> = tx
            .query_row("SELECT MAX(rowid) FROM (SELECT rowid FROM exchanges ORDER BY rowid LIMIT 64)", [], |row| row.get(0))
            .map_err(map_db)?;
        let Some(last) = last else { break };
        tx.execute(&copy, [last]).map_err(map_db)?;
        tx.execute("DELETE FROM exchanges WHERE rowid <= ?1", [last]).map_err(map_db)?;
    }
    tx.execute("DROP TABLE exchanges", []).map_err(map_db)?;
    tx.execute(&format!("ALTER TABLE {COPY} RENAME TO exchanges"), []).map_err(map_db)?;
    // The indexes went with the old table. Every statement here is `IF NOT EXISTS`.
    for statement in migration_statements(SqlDialect::Sqlite) {
        tx.execute(&statement, []).map_err(map_db)?;
    }
    let (violations_after, rows_after) = (violations(&tx)?, count(&tx)?);
    if violations_after != violations_before || rows_after != rows_before {
        return Err(StoreError::Db(format!(
            "rebuilding exchanges changed {rows_before} rows to {rows_after} and {violations_before} foreign key violations to {violations_after}"
        )));
    }
    tx.commit().map_err(map_db)?;
    Ok(Some(rows_after))
}

/// Validates that a task_id actually belongs to `project_id`; returns None if missing/invalid
/// so logging a request never fails due to a stale task header while keeping FK integrity strict.
fn sanitize_task_id(conn: &Connection, project_id: &str, task_id: Option<&str>) -> Option<String> {
    let tid = task_id?.trim();
    if tid.is_empty() {
        return None;
    }
    let exists: Option<String> = conn
        .query_row(
            "SELECT id FROM tasks WHERE id = ?1 AND project_id = ?2",
            params![tid, project_id],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    exists
}

impl ProjectStore for SqliteStore {
    fn backend_name(&self) -> &'static str {
        "sqlite"
    }

    fn save_crawl_report_at(&self, project: &str, id: &str, status: &str, created_at_ms: i64, json: &str) -> StoreResult<()> {
        let count = self
            .lock()?
            .execute(
                "INSERT INTO crawl_reports(project_id,job_id,status,report_json,created_at_ms) VALUES (?1,?2,?3,?4,?5)
            ON CONFLICT(job_id) DO UPDATE SET status=excluded.status, report_json=excluded.report_json, created_at_ms=excluded.created_at_ms
            WHERE crawl_reports.project_id=excluded.project_id",
                params![project, id, status, json, created_at_ms],
            )
            .map_err(map_db)?;
        if count == 0 {
            return Err(StoreError::Conflict(
                "crawl report belongs to another project".into(),
            ));
        }
        Ok(())
    }

    fn crawl_report(&self, project: &str, id: &str) -> StoreResult<Option<String>> {
        self.lock()?
            .query_row(
                "SELECT report_json FROM crawl_reports WHERE project_id=?1 AND job_id=?2",
                params![project, id],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_db)
    }

    fn crawl_reports(&self, project: &str, running_only: bool) -> StoreResult<Vec<(String, String)>> {
        let conn = self.lock()?;
        let sql = if running_only {
            "SELECT job_id,report_json FROM crawl_reports WHERE project_id=?1 AND status='running'"
        } else {
            "SELECT job_id,report_json FROM crawl_reports WHERE project_id=?1"
        };
        let mut stmt = conn.prepare(sql).map_err(map_db)?;
        let rows = stmt
            .query_map([project], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(map_db)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_db)
    }

    fn recent_crawl_reports(&self, project: &str, limit: i64, offset: i64) -> StoreResult<Vec<(String, String)>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare("SELECT job_id,report_json FROM crawl_reports WHERE project_id=?1
            ORDER BY created_at_ms DESC,job_id DESC LIMIT ?2 OFFSET ?3").map_err(map_db)?;
        let rows = stmt.query_map(params![project, limit, offset], |row| Ok((row.get(0)?, row.get(1)?))).map_err(map_db)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_db)
    }

    fn get_meta(&self, key: &str) -> StoreResult<Option<String>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT value FROM node_meta WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_db)
    }

    fn set_meta(&self, key: &str, value: &str) -> StoreResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO node_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )
        .map_err(map_db)?;
        Ok(())
    }

    fn create_project(&self, name: &str, description: &str, created_by: &str) -> StoreResult<Project> {
        let conn = self.lock()?;
        let now = now_ms();
        let project = Project {
            id: new_id(),
            name: name.trim().to_string(),
            description: description.to_string(),
            created_by: created_by.to_string(),
            created_at_ms: now,
            updated_at_ms: now,
        };
        conn.execute(
            "INSERT INTO projects (id, name, description, created_by, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                project.id,
                project.name,
                project.description,
                project.created_by,
                project.created_at_ms,
                project.updated_at_ms
            ],
        )
        .map_err(map_db)?;
        Ok(project)
    }

    fn get_project(&self, id: &str) -> StoreResult<Option<Project>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, description, created_by, created_at_ms, updated_at_ms
             FROM projects WHERE id = ?1",
            params![id],
            row_to_project,
        )
        .optional()
        .map_err(map_db)
    }

    fn get_project_by_name(&self, name: &str) -> StoreResult<Option<Project>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, description, created_by, created_at_ms, updated_at_ms
             FROM projects WHERE name = ?1",
            params![name],
            row_to_project,
        )
        .optional()
        .map_err(map_db)
    }

    fn list_projects(&self) -> StoreResult<Vec<Project>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, description, created_by, created_at_ms, updated_at_ms
                 FROM projects ORDER BY created_at_ms ASC",
            )
            .map_err(map_db)?;
        let rows = stmt
            .query_map([], row_to_project)
            .map_err(map_db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_db)?;
        Ok(rows)
    }

    fn create_task(&self, task: &TaskRecord) -> StoreResult<TaskRecord> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO tasks (id, project_id, title, description, status, assignee, external_ref, created_by, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                task.id,
                task.project_id,
                task.title,
                task.description,
                task.status,
                task.assignee,
                task.external_ref,
                task.created_by,
                task.created_at_ms,
                task.updated_at_ms,
            ],
        )
        .map_err(map_db)?;
        Ok(task.clone())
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
        let existing = self
            .get_task(project_id, task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {task_id}")))?;
        let updated = TaskRecord {
            title: title.map(|s| s.to_string()).unwrap_or(existing.title),
            description: description
                .map(|s| s.to_string())
                .unwrap_or(existing.description),
            status: status.map(|s| s.to_string()).unwrap_or(existing.status),
            assignee: assignee.map(|s| s.to_string()).unwrap_or(existing.assignee),
            external_ref: external_ref
                .map(|s| s.to_string())
                .unwrap_or(existing.external_ref),
            updated_at_ms: now_ms(),
            ..existing
        };
        let conn = self.lock()?;
        conn.execute(
            "UPDATE tasks SET title = ?1, description = ?2, status = ?3, assignee = ?4, external_ref = ?5, updated_at_ms = ?6
             WHERE id = ?7 AND project_id = ?8",
            params![
                updated.title,
                updated.description,
                updated.status,
                updated.assignee,
                updated.external_ref,
                updated.updated_at_ms,
                updated.id,
                updated.project_id,
            ],
        )
        .map_err(map_db)?;
        Ok(updated)
    }

    fn get_task(&self, project_id: &str, task_id: &str) -> StoreResult<Option<TaskRecord>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, project_id, title, description, status, assignee, external_ref, created_by, created_at_ms, updated_at_ms
             FROM tasks WHERE id = ?1 AND project_id = ?2",
            params![task_id, project_id],
            row_to_task,
        )
        .optional()
        .map_err(map_db)
    }

    fn list_tasks(&self, project_id: &str) -> StoreResult<Vec<TaskRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, title, description, status, assignee, external_ref, created_by, created_at_ms, updated_at_ms
                 FROM tasks WHERE project_id = ?1 ORDER BY updated_at_ms DESC",
            )
            .map_err(map_db)?;
        let rows = stmt
            .query_map(params![project_id], row_to_task)
            .map_err(map_db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_db)?;
        Ok(rows)
    }

    fn insert_exchange(&self, ex: &NewExchange) -> StoreResult<ExchangeSummary> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(map_db)?;

        let next_seq: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(sequence_num), 0) + 1 FROM exchanges WHERE project_id = ?1",
                params![ex.project_id],
                |r| r.get(0),
            )
            .map_err(map_db)?;

        let valid_task_id = sanitize_task_id(&tx, &ex.project_id, ex.attribution.task_id.as_deref());
        let valid_parent_id = ex.parent_exchange_id.as_deref().and_then(|pid| {
            tx.query_row(
                "SELECT id FROM exchanges WHERE id = ?1 AND project_id = ?2",
                params![pid, ex.project_id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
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

        tx.execute(
            "INSERT INTO exchanges (
                id, project_id, sequence_num, scheme, host, port, method, path, query, http_version,
                status_code, content_type, req_len, resp_len, duration_ms,
                req_raw, resp_raw, req_original_raw, resp_original_raw, interim_resp_json,
                req_headers_json, resp_headers_json,
                source, actor_name, actor_kind, task_id, parent_exchange_id,
                in_scope, intercepted, modified, is_websocket, tags_json, notes, error_text,
                attempt_state, failure_stage, transforms_json, truncated, created_at_ms,
                attribution_basis
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14, ?15,
                ?16, ?17, ?18, ?19, ?20,
                ?21, ?22,
                ?23, ?24, ?25, ?26, ?27,
                ?28, ?29, ?30, ?31, ?32, ?33, ?34,
                ?35, ?36, ?37, ?38, ?39,
                ?40
             )",
            params![
                ex.id,
                ex.project_id,
                next_seq,
                ex.scheme,
                ex.host,
                ex.port as i64,
                ex.method,
                ex.path,
                ex.query,
                ex.http_version,
                ex.status_code.map(|c| c as i64),
                ex.content_type,
                req_len,
                resp_len,
                ex.duration_ms,
                ex.req_raw,
                ex.resp_raw,
                ex.req_original_raw,
                ex.resp_original_raw,
                interim_resp_json,
                req_headers_json,
                resp_headers_json,
                ex.source.as_str(),
                ex.attribution.actor_name,
                ex.attribution.actor_kind.as_str(),
                valid_task_id,
                valid_parent_id,
                bool_to_int(ex.in_scope),
                bool_to_int(ex.intercepted),
                bool_to_int(ex.modified),
                bool_to_int(ex.is_websocket),
                tags_json,
                ex.notes,
                ex.error_text,
                attempt_state,
                ex.failure_stage,
                transforms_json,
                bool_to_int(ex.truncated),
                ex.created_at_ms,
                ex.attribution.basis.as_str(),
            ],
        )
        .map_err(map_db)?;

        tx.commit().map_err(map_db)?;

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
            attribution_basis: ex.attribution.basis,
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
    }

    fn get_exchange(&self, project_id: &str, exchange_id: &str) -> StoreResult<Option<ExchangeDetail>> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT id, project_id, sequence_num, scheme, host, port, method, path, query, http_version,
                        status_code, content_type, req_len, resp_len, duration_ms,
                        source, actor_name, actor_kind, task_id, parent_exchange_id,
                        in_scope, intercepted, modified, is_websocket, tags_json, notes, error_text, created_at_ms,
                        attempt_state, failure_stage, transforms_json, truncated, attribution_basis,
                        req_raw, resp_raw, req_original_raw, resp_original_raw, interim_resp_json,
                        req_headers_json, resp_headers_json
                 FROM exchanges WHERE id = ?1 AND project_id = ?2",
                params![exchange_id, project_id],
                |r| {
                    let summary = row_to_exchange_summary(r)?;
                    let req_raw: Vec<u8> = r.get(33)?;
                    let resp_raw: Vec<u8> = r.get(34)?;
                    let req_orig: Vec<u8> = r.get(35)?;
                    let resp_orig: Vec<u8> = r.get(36)?;
                    let interim_json: String = r.get(37)?;
                    let req_h_str: String = r.get(38)?;
                    let resp_h_str: String = r.get(39)?;
                    let req_headers: Vec<RawHeader> = serde_json::from_str(&req_h_str).unwrap_or_default();
                    let resp_headers: Vec<RawHeader> = serde_json::from_str(&resp_h_str).unwrap_or_default();
                    let interim_b64: Vec<String> = serde_json::from_str(&interim_json).unwrap_or_default();
                    let interim_raw: Vec<Vec<u8>> = interim_b64
                        .into_iter()
                        .filter_map(|s| STANDARD.decode(s).ok())
                        .collect();
                    Ok(ExchangeDetail::from_parts(
                        summary,
                        req_raw,
                        resp_raw,
                        req_orig,
                        resp_orig,
                        interim_raw,
                        req_headers,
                        resp_headers,
                    ))
                },
            )
            .optional()
            .map_err(map_db)?;
        Ok(row)
    }

    fn history_text(&self, project: &str, id: &str) -> StoreResult<Option<crate::HistoryText>> {
        self.lock()?.query_row(
            "SELECT req_raw,resp_raw,req_headers_json,resp_headers_json FROM exchanges WHERE id=?1 AND project_id=?2",
            params![id,project], |r| Ok(crate::HistoryText::from_columns(
                r.get(0)?, r.get(1)?, &r.get::<_,String>(2)?, &r.get::<_,String>(3)?)),
        ).optional().map_err(map_db)
    }

    fn list_ordered_history_page(
        &self,
        project: &str,
        order: crate::HistoryOrder,
        high: i64,
        cursor: Option<&ExchangeSummary>,
        count: usize,
    ) -> StoreResult<Vec<ExchangeSummary>> {
        let limit = count.clamp(1, 1000) as i64;
        let (sql, key) = order.page_sql(SqlDialect::Sqlite, cursor);
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&sql).map_err(map_db)?;
        let rows = match (cursor, key) {
            (Some(row), Some(key)) => stmt.query_map(
                params![project, limit, high, row.sequence_num, key],
                row_to_exchange_summary,
            ),
            (Some(row), None) => stmt.query_map(
                params![project, limit, high, row.sequence_num],
                row_to_exchange_summary,
            ),
            (None, _) => stmt.query_map(params![project, limit, high], row_to_exchange_summary),
        }
        .map_err(map_db)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_db)
    }

    fn list_exchange_summaries(&self, project_id: &str, limit: usize) -> StoreResult<Vec<ExchangeSummary>> {
        let conn = self.lock()?;
        let cap = if limit == 0 { 25_000 } else { limit.min(100_000) } as i64;
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, sequence_num, scheme, host, port, method, path, query, http_version,
                        status_code, content_type, req_len, resp_len, duration_ms,
                        source, actor_name, actor_kind, task_id, parent_exchange_id,
                        in_scope, intercepted, modified, is_websocket, tags_json, notes, error_text, created_at_ms,
                        attempt_state, failure_stage, transforms_json, truncated, attribution_basis
                 FROM exchanges
                 WHERE project_id = ?1
                 ORDER BY sequence_num DESC
                 LIMIT ?2",
            )
            .map_err(map_db)?;
        let rows = stmt
            .query_map(params![project_id, cap], row_to_exchange_summary)
            .map_err(map_db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_db)?;
        Ok(rows)
    }

    fn list_status_summaries_page(&self, project: &str, status: u16, before: Option<i64>, limit: usize) -> StoreResult<Vec<ExchangeSummary>> {
        self.project_summary_page(project, before, Some(status), limit)
    }

    fn list_project_exchange_summaries_page(&self, project: &str, before: Option<i64>, limit: usize) -> StoreResult<Vec<ExchangeSummary>> {
        self.project_summary_page(project, before, None, limit)
    }

    fn migration_exchange_ids(
        &self,
        project_id: &str,
        after_sequence: i64,
        through_sequence: i64,
    ) -> StoreResult<Vec<(i64, String)>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT sequence_num, id FROM exchanges
             WHERE project_id = ?1 AND sequence_num > ?2 AND sequence_num <= ?3
             ORDER BY sequence_num LIMIT 1000",
        ).map_err(map_db)?;
        let rows = statement
            .query_map(params![project_id, after_sequence, through_sequence], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(map_db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_db)?;
        Ok(rows)
    }

    fn list_origin_exchange_summaries_page(&self, project_id: &str, scheme: &str, host: &str, port: u16, before_sequence: Option<i64>, limit: usize) -> StoreResult<Vec<ExchangeSummary>> {
        let conn = self.lock()?;
        let cap = limit.clamp(1, 1000) as i64;
        let cursor_clause = if before_sequence.is_some() { "AND sequence_num < ?6" } else { "" };
        let sql = format!(
            "SELECT id, project_id, sequence_num, scheme, host, port, method, path, query, http_version,
                    status_code, content_type, req_len, resp_len, duration_ms,
                    source, actor_name, actor_kind, task_id, parent_exchange_id,
                    in_scope, intercepted, modified, is_websocket, tags_json, notes, error_text, created_at_ms,
                    attempt_state, failure_stage, transforms_json, truncated, attribution_basis
             FROM exchanges
             WHERE project_id = ?1 AND scheme = ?2 AND host = ?3 AND port = ?4
                   {cursor_clause}
             ORDER BY sequence_num DESC LIMIT ?5"
        );
        let mut stmt = conn.prepare(&sql).map_err(map_db)?;
        let rows = match before_sequence {
            Some(before) => stmt.query_map(params![project_id, scheme, host, port as i64, cap, before], row_to_exchange_summary),
            None => stmt.query_map(params![project_id, scheme, host, port as i64, cap], row_to_exchange_summary),
        }
            .map_err(map_db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_db)?;
        Ok(rows)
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
        let mut connection = self.lock()?;
        let tx = connection.transaction().map_err(map_db)?;
        let updated = match previous {
            Some(old) => tx.execute("UPDATE node_meta SET value=?2 WHERE key=?1 AND value=?3", params![key, json, old]),
            None => tx.execute("INSERT INTO node_meta(key,value) VALUES (?1,?2) ON CONFLICT DO NOTHING", params![key, json]),
        }.map_err(map_db)?;
        if updated != 1 {
            return Err(StoreError::Conflict("destination Quickscan reports changed during migration".into()));
        }
        {
            let mut insert = tx.prepare("INSERT INTO crawl_reports(project_id,job_id,status,report_json,created_at_ms) VALUES (?1,?2,?3,?4,?5)").map_err(map_db)?;
            for (id, status, snapshot) in snapshots {
                insert.execute(params![project_id,id,status,snapshot,crate::report_created_at(snapshot)]).map_err(map_db)?;
            }
        }
        {
            let mut insert = tx.prepare("INSERT INTO crawl_page_captures(project_id,job_id,depth,sequence_num) VALUES (?1,?2,?3,?4)").map_err(map_db)?;
            for (job, depth, sequence) in captures {
                insert.execute(params![project_id, job, depth, sequence]).map_err(map_db)?;
            }
        }
        tx.commit().map_err(map_db)
    }

    fn index_crawl_capture(&self, project_id: &str, job_id: &str, depth: u32, sequence_num: i64) -> StoreResult<()> {
        self.lock()?.execute("INSERT INTO crawl_page_captures(project_id,job_id,depth,sequence_num) VALUES (?1,?2,?3,?4) ON CONFLICT DO NOTHING",
            params![project_id, job_id, depth, sequence_num]).map_err(map_db)?;
        Ok(())
    }

    fn list_crawl_captures(&self, project_id: &str, job_id: &str, depth: u32, after: i64, limit: usize) -> StoreResult<Vec<CrawlPageCapture>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare("SELECT e.id,e.sequence_num,e.method,e.scheme,e.host,e.port,e.path,e.query,e.status_code
                 FROM crawl_page_captures p JOIN exchanges e ON e.project_id=p.project_id AND e.sequence_num=p.sequence_num
                 WHERE p.project_id=?1 AND p.job_id=?2 AND p.depth=?3 AND p.sequence_num>?4
                 ORDER BY p.sequence_num LIMIT ?5").map_err(map_db)?;
        let rows = stmt.query_map(params![project_id, job_id, depth, after, limit as i64], |r| Ok(CrawlPageCapture {
            exchange_id: r.get(0)?, sequence_num: r.get(1)?, method: r.get(2)?, scheme: r.get(3)?,
            host: r.get(4)?, port: r.get(5)?, path: r.get(6)?, query: r.get(7)?, status_code: r.get(8)?,
        })).map_err(map_db)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_db)
    }

    fn update_exchange_annotation(&self, project_id: &str, exchange_id: &str, tags: &[String], notes: &str) -> StoreResult<()> {
        let conn = self.lock()?;
        let tags_json = serde_json::to_string(tags).unwrap_or_else(|_| "[]".into());
        let changed = conn
            .execute(
                "UPDATE exchanges SET tags_json = ?1, notes = ?2 WHERE id = ?3 AND project_id = ?4",
                params![tags_json, notes, exchange_id, project_id],
            )
            .map_err(map_db)?;
        if changed == 0 {
            return Err(StoreError::NotFound(format!("exchange {exchange_id}")));
        }
        Ok(())
    }

    fn insert_ws_frame(&self, frame: &WsFrameRecord) -> StoreResult<WsFrameRecord> {
        let conn = self.lock()?;
        let valid_task = sanitize_task_id(&conn, &frame.project_id, frame.task_id.as_deref());
        conn.execute(
            "INSERT INTO ws_frames (
                id, project_id, exchange_id, frame_index, direction, opcode, fin,
                payload_raw, payload_text, modified, dropped, actor_name, actor_kind, task_id, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                frame.id,
                frame.project_id,
                frame.exchange_id,
                frame.frame_index,
                frame.direction.as_str(),
                frame.opcode as i64,
                bool_to_int(frame.fin),
                frame.payload_raw,
                frame.payload_text,
                bool_to_int(frame.modified),
                bool_to_int(frame.dropped),
                frame.actor_name,
                frame.actor_kind.as_str(),
                valid_task,
                frame.created_at_ms,
            ],
        )
        .map_err(map_db)?;
        let mut saved = frame.clone();
        saved.task_id = valid_task;
        Ok(saved)
    }

    fn list_ws_frames(&self, project_id: &str, exchange_id: &str) -> StoreResult<Vec<WsFrameRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, exchange_id, frame_index, direction, opcode, fin,
                        payload_raw, payload_text, modified, dropped, actor_name, actor_kind, task_id, created_at_ms
                 FROM ws_frames WHERE project_id = ?1 AND exchange_id = ?2 ORDER BY frame_index ASC",
            )
            .map_err(map_db)?;
        let rows = stmt
            .query_map(params![project_id, exchange_id], |r| {
                let raw: Vec<u8> = r.get(7)?;
                let b64 = STANDARD.encode(&raw);
                Ok(WsFrameRecord {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    exchange_id: r.get(2)?,
                    frame_index: r.get(3)?,
                    direction: WsDirection::parse(&r.get::<_, String>(4)?),
                    opcode: r.get::<_, i64>(5)? as u8,
                    fin: r.get::<_, i64>(6)? != 0,
                    payload_raw: raw,
                    payload_base64: b64,
                    payload_text: r.get(8)?,
                    modified: r.get::<_, i64>(9)? != 0,
                    dropped: r.get::<_, i64>(10)? != 0,
                    actor_name: r.get(11)?,
                    actor_kind: ActorKind::parse(&r.get::<_, String>(12)?),
                    task_id: r.get(13)?,
                    created_at_ms: r.get(14)?,
                })
            })
            .map_err(map_db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_db)?;
        Ok(rows)
    }

    fn create_replay_session(&self, session: &ReplaySession) -> StoreResult<ReplaySession> {
        let conn = self.lock()?;
        let valid_task = sanitize_task_id(&conn, &session.project_id, session.task_id.as_deref());
        conn.execute(
            "INSERT INTO replay_sessions (
                id, project_id, name, target_host, target_port, use_tls, raw_request,
                auto_content_length, source_exchange_id, actor_name, actor_kind, task_id, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                session.id,
                session.project_id,
                session.name,
                session.target_host,
                session.target_port as i64,
                bool_to_int(session.use_tls),
                session.raw_request,
                bool_to_int(session.auto_content_length),
                session.source_exchange_id,
                session.actor_name,
                session.actor_kind.as_str(),
                valid_task,
                session.created_at_ms,
                session.updated_at_ms,
            ],
        )
        .map_err(map_db)?;
        let mut s = session.clone();
        s.task_id = valid_task;
        Ok(s)
    }

    fn update_replay_session(&self, session: &ReplaySession) -> StoreResult<ReplaySession> {
        let conn = self.lock()?;
        let valid_task = sanitize_task_id(&conn, &session.project_id, session.task_id.as_deref());
        let updated_at = now_ms();
        let changed = conn
            .execute(
                "UPDATE replay_sessions
                 SET name = ?1, target_host = ?2, target_port = ?3, use_tls = ?4,
                     raw_request = ?5, auto_content_length = ?6, task_id = ?7, updated_at_ms = ?8
                 WHERE id = ?9 AND project_id = ?10",
                params![
                    session.name,
                    session.target_host,
                    session.target_port as i64,
                    bool_to_int(session.use_tls),
                    session.raw_request,
                    bool_to_int(session.auto_content_length),
                    valid_task,
                    updated_at,
                    session.id,
                    session.project_id,
                ],
            )
            .map_err(map_db)?;
        if changed == 0 {
            return Err(StoreError::NotFound(format!("replay session {}", session.id)));
        }
        let mut s = session.clone();
        s.task_id = valid_task;
        s.updated_at_ms = updated_at;
        Ok(s)
    }

    fn get_replay_session(&self, project_id: &str, session_id: &str) -> StoreResult<Option<ReplaySession>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, project_id, name, target_host, target_port, use_tls, raw_request,
                    auto_content_length, source_exchange_id, actor_name, actor_kind, task_id, created_at_ms, updated_at_ms
             FROM replay_sessions WHERE id = ?1 AND project_id = ?2",
            params![session_id, project_id],
            row_to_replay_session,
        )
        .optional()
        .map_err(map_db)
    }

    fn list_replay_sessions(&self, project_id: &str) -> StoreResult<Vec<ReplaySession>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, name, target_host, target_port, use_tls, raw_request,
                        auto_content_length, source_exchange_id, actor_name, actor_kind, task_id, created_at_ms, updated_at_ms
                 FROM replay_sessions WHERE project_id = ?1 ORDER BY updated_at_ms DESC",
            )
            .map_err(map_db)?;
        let rows = stmt
            .query_map(params![project_id], row_to_replay_session)
            .map_err(map_db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_db)?;
        Ok(rows)
    }

    fn delete_replay_session(&self, project_id: &str, session_id: &str) -> StoreResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM replay_sessions WHERE id = ?1 AND project_id = ?2",
            params![session_id, project_id],
        )
        .map_err(map_db)?;
        Ok(())
    }

    fn insert_replay_entry(&self, entry: &ReplayEntry) -> StoreResult<ReplayEntry> {
        let conn = self.lock()?;
        let valid_task = sanitize_task_id(&conn, &entry.project_id, entry.task_id.as_deref());
        let req_bytes = STANDARD.decode(&entry.raw_request_base64).unwrap_or_else(|_| entry.raw_request_text.as_bytes().to_vec());
        let resp_bytes = STANDARD.decode(&entry.raw_response_base64).unwrap_or_else(|_| entry.raw_response_text.as_bytes().to_vec());
        conn.execute(
            "INSERT INTO replay_entries (
                id, project_id, session_id, exchange_id, raw_request, raw_response,
                status_code, duration_ms, actor_name, actor_kind, task_id, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                entry.id,
                entry.project_id,
                entry.session_id,
                entry.exchange_id,
                req_bytes,
                resp_bytes,
                entry.status_code.map(|c| c as i64),
                entry.duration_ms,
                entry.actor_name,
                entry.actor_kind.as_str(),
                valid_task,
                entry.created_at_ms,
            ],
        )
        .map_err(map_db)?;
        let mut e = entry.clone();
        e.task_id = valid_task;
        Ok(e)
    }

    fn list_replay_entries(&self, project_id: &str, session_id: &str) -> StoreResult<Vec<ReplayEntry>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, session_id, exchange_id, raw_request, raw_response,
                        status_code, duration_ms, actor_name, actor_kind, task_id, created_at_ms
                 FROM replay_entries WHERE project_id = ?1 AND session_id = ?2 ORDER BY created_at_ms DESC",
            )
            .map_err(map_db)?;
        let rows = stmt
            .query_map(params![project_id, session_id], |r| {
                let req: Vec<u8> = r.get(4)?;
                let resp: Vec<u8> = r.get(5)?;
                Ok(ReplayEntry {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    session_id: r.get(2)?,
                    exchange_id: r.get(3)?,
                    raw_request_text: String::from_utf8_lossy(&req).to_string(),
                    raw_response_text: String::from_utf8_lossy(&resp).to_string(),
                    raw_request_base64: STANDARD.encode(&req),
                    raw_response_base64: STANDARD.encode(&resp),
                    status_code: r.get::<_, Option<i64>>(6)?.map(|c| c as u16),
                    duration_ms: r.get(7)?,
                    actor_name: r.get(8)?,
                    actor_kind: ActorKind::parse(&r.get::<_, String>(9)?),
                    task_id: r.get(10)?,
                    created_at_ms: r.get(11)?,
                })
            })
            .map_err(map_db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_db)?;
        Ok(rows)
    }

    fn upsert_scope_rule(&self, rule: &ScopeRule, created_by: &str) -> StoreResult<ScopeRule> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO scope_rules (
                id, project_id, rule_type, scheme, host_pattern, port, path_pattern,
                is_regex, enabled, priority, created_by, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(id) DO UPDATE SET
                rule_type = excluded.rule_type,
                scheme = excluded.scheme,
                host_pattern = excluded.host_pattern,
                port = excluded.port,
                path_pattern = excluded.path_pattern,
                is_regex = excluded.is_regex,
                enabled = excluded.enabled,
                priority = excluded.priority",
            params![
                rule.id,
                rule.project_id,
                rule.rule_type.as_str(),
                rule.scheme.as_deref().unwrap_or(""),
                rule.host_pattern,
                rule.port.map(|p| p as i64),
                rule.path_pattern.as_deref().unwrap_or(""),
                bool_to_int(rule.is_regex),
                bool_to_int(rule.enabled),
                rule.priority,
                created_by,
                now_ms(),
            ],
        )
        .map_err(map_db)?;
        Ok(rule.clone())
    }

    fn list_scope_rules(&self, project_id: &str) -> StoreResult<Vec<ScopeRule>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, rule_type, scheme, host_pattern, port, path_pattern, is_regex, enabled, priority
                 FROM scope_rules WHERE project_id = ?1 ORDER BY priority ASC, created_at_ms ASC",
            )
            .map_err(map_db)?;
        let rows = stmt
            .query_map(params![project_id], |r| {
                let scheme: String = r.get(3)?;
                let path_pat: String = r.get(6)?;
                Ok(ScopeRule {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    rule_type: ScopeRuleType::parse(&r.get::<_, String>(2)?),
                    scheme: if scheme.is_empty() { None } else { Some(scheme) },
                    host_pattern: r.get(4)?,
                    port: r.get::<_, Option<i64>>(5)?.map(|p| p as u16),
                    path_pattern: if path_pat.is_empty() { None } else { Some(path_pat) },
                    is_regex: r.get::<_, i64>(7)? != 0,
                    enabled: r.get::<_, i64>(8)? != 0,
                    priority: r.get(9)?,
                })
            })
            .map_err(map_db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_db)?;
        Ok(rows)
    }

    fn delete_scope_rule(&self, project_id: &str, rule_id: &str) -> StoreResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM scope_rules WHERE id = ?1 AND project_id = ?2",
            params![rule_id, project_id],
        )
        .map_err(map_db)?;
        Ok(())
    }

    fn upsert_rewrite_rule(&self, rule: &RewriteRule, created_by: &str) -> StoreResult<RewriteRule> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO rewrite_rules (
                id, project_id, name, direction, target, match_pattern, replace_value,
                is_regex, enabled, priority, created_by, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                direction = excluded.direction,
                target = excluded.target,
                match_pattern = excluded.match_pattern,
                replace_value = excluded.replace_value,
                is_regex = excluded.is_regex,
                enabled = excluded.enabled,
                priority = excluded.priority",
            params![
                rule.id,
                rule.project_id,
                rule.name,
                rule.direction.as_str(),
                rule.target.as_str(),
                rule.match_pattern,
                rule.replace_value,
                bool_to_int(rule.is_regex),
                bool_to_int(rule.enabled),
                rule.priority,
                created_by,
                now_ms(),
            ],
        )
        .map_err(map_db)?;
        Ok(rule.clone())
    }

    fn list_rewrite_rules(&self, project_id: &str) -> StoreResult<Vec<RewriteRule>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, name, direction, target, match_pattern, replace_value, is_regex, enabled, priority
                 FROM rewrite_rules WHERE project_id = ?1 ORDER BY priority ASC, created_at_ms ASC",
            )
            .map_err(map_db)?;
        let rows = stmt
            .query_map(params![project_id], |r| {
                Ok(RewriteRule {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    name: r.get(2)?,
                    direction: RewriteDirection::parse(&r.get::<_, String>(3)?),
                    target: RewriteTarget::parse(&r.get::<_, String>(4)?),
                    match_pattern: r.get(5)?,
                    replace_value: r.get(6)?,
                    is_regex: r.get::<_, i64>(7)? != 0,
                    enabled: r.get::<_, i64>(8)? != 0,
                    priority: r.get(9)?,
                })
            })
            .map_err(map_db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_db)?;
        Ok(rows)
    }

    fn delete_rewrite_rule(&self, project_id: &str, rule_id: &str) -> StoreResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM rewrite_rules WHERE id = ?1 AND project_id = ?2",
            params![rule_id, project_id],
        )
        .map_err(map_db)?;
        Ok(())
    }

    fn insert_fuzz_job(&self, job: &FuzzJobRecord) -> StoreResult<FuzzJobRecord> {
        let conn = self.lock()?;
        let valid_task = sanitize_task_id(&conn, &job.project_id, job.task_id.as_deref());
        let sets_json = serde_json::to_string(&job.payload_sets).unwrap_or_else(|_| "[]".into());
        conn.execute(
            "INSERT INTO fuzz_jobs (
                id, project_id, name, target_host, target_port, use_tls, attack_mode,
                template_raw, payload_sets_json, grep_pattern, concurrency, delay_ms,
                auto_content_length, status, total_requests, completed_requests,
                actor_name, actor_kind, task_id, created_at_ms, finished_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
            params![
                job.id,
                job.project_id,
                job.name,
                job.target_host,
                job.target_port as i64,
                bool_to_int(job.use_tls),
                job.attack_mode.as_str(),
                job.template_raw,
                sets_json,
                job.grep_pattern,
                job.concurrency as i64,
                job.delay_ms as i64,
                bool_to_int(job.auto_content_length),
                job.status,
                job.total_requests,
                job.completed_requests,
                job.actor_name,
                job.actor_kind.as_str(),
                valid_task,
                job.created_at_ms,
                job.finished_at_ms,
            ],
        )
        .map_err(map_db)?;
        let mut j = job.clone();
        j.task_id = valid_task;
        Ok(j)
    }

    fn update_fuzz_job_progress(
        &self,
        project_id: &str,
        job_id: &str,
        status: &str,
        completed: i64,
        finished_at_ms: Option<i64>,
    ) -> StoreResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE fuzz_jobs SET status = ?1, completed_requests = ?2, finished_at_ms = ?3
             WHERE id = ?4 AND project_id = ?5",
            params![status, completed, finished_at_ms, job_id, project_id],
        )
        .map_err(map_db)?;
        Ok(())
    }

    fn get_fuzz_job(&self, project_id: &str, job_id: &str) -> StoreResult<Option<FuzzJobRecord>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, project_id, name, target_host, target_port, use_tls, attack_mode,
                    template_raw, payload_sets_json, grep_pattern, concurrency, delay_ms,
                    auto_content_length, status, total_requests, completed_requests,
                    actor_name, actor_kind, task_id, created_at_ms, finished_at_ms
             FROM fuzz_jobs WHERE id = ?1 AND project_id = ?2",
            params![job_id, project_id],
            row_to_fuzz_job,
        )
        .optional()
        .map_err(map_db)
    }

    fn list_fuzz_jobs(&self, project_id: &str) -> StoreResult<Vec<FuzzJobRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, name, target_host, target_port, use_tls, attack_mode,
                        template_raw, payload_sets_json, grep_pattern, concurrency, delay_ms,
                        auto_content_length, status, total_requests, completed_requests,
                        actor_name, actor_kind, task_id, created_at_ms, finished_at_ms
                 FROM fuzz_jobs WHERE project_id = ?1 ORDER BY created_at_ms DESC",
            )
            .map_err(map_db)?;
        let rows = stmt
            .query_map(params![project_id], row_to_fuzz_job)
            .map_err(map_db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_db)?;
        Ok(rows)
    }

    fn insert_fuzz_result(&self, res: &FuzzResultRecord) -> StoreResult<FuzzResultRecord> {
        let conn = self.lock()?;
        let payloads_json = serde_json::to_string(&res.payloads).unwrap_or_else(|_| "[]".into());
        conn.execute(
            "INSERT INTO fuzz_results (
                id, project_id, job_id, exchange_id, iteration, payloads_json,
                status_code, resp_len, word_count, line_count, duration_ms, grep_matched, error_text, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                res.id,
                res.project_id,
                res.job_id,
                res.exchange_id,
                res.iteration,
                payloads_json,
                res.status_code.map(|c| c as i64),
                res.resp_len,
                res.word_count,
                res.line_count,
                res.duration_ms,
                bool_to_int(res.grep_matched),
                res.error_text,
                res.created_at_ms,
            ],
        )
        .map_err(map_db)?;
        Ok(res.clone())
    }

    fn list_fuzz_results(&self, project_id: &str, job_id: &str) -> StoreResult<Vec<FuzzResultRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, job_id, exchange_id, iteration, payloads_json,
                        status_code, resp_len, word_count, line_count, duration_ms, grep_matched, error_text, created_at_ms
                 FROM fuzz_results WHERE project_id = ?1 AND job_id = ?2 ORDER BY iteration ASC",
            )
            .map_err(map_db)?;
        let rows = stmt
            .query_map(params![project_id, job_id], |r| {
                let payloads_s: String = r.get(5)?;
                Ok(FuzzResultRecord {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    job_id: r.get(2)?,
                    exchange_id: r.get(3)?,
                    iteration: r.get(4)?,
                    payloads: serde_json::from_str(&payloads_s).unwrap_or_default(),
                    status_code: r.get::<_, Option<i64>>(6)?.map(|c| c as u16),
                    resp_len: r.get(7)?,
                    word_count: r.get(8)?,
                    line_count: r.get(9)?,
                    duration_ms: r.get(10)?,
                    grep_matched: r.get::<_, i64>(11)? != 0,
                    error_text: r.get(12)?,
                    created_at_ms: r.get(13)?,
                })
            })
            .map_err(map_db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_db)?;
        Ok(rows)
    }

    fn insert_finding(&self, finding: &FindingRecord) -> StoreResult<FindingRecord> {
        let conn = self.lock()?;
        let valid_task = sanitize_task_id(&conn, &finding.project_id, finding.task_id.as_deref());
        conn.execute(
            "INSERT INTO findings (
                id, project_id, exchange_id, rule_id, title, severity, category, confidence,
                description, evidence, remediation, status, actor_name, actor_kind, task_id, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                finding.id,
                finding.project_id,
                finding.exchange_id,
                finding.rule_id,
                finding.title,
                finding.severity,
                finding.category,
                finding.confidence,
                finding.description,
                finding.evidence,
                finding.remediation,
                finding.status,
                finding.actor_name,
                finding.actor_kind.as_str(),
                valid_task,
                finding.created_at_ms,
            ],
        )
        .map_err(map_db)?;
        let mut f = finding.clone();
        f.task_id = valid_task;
        Ok(f)
    }

    fn list_findings(&self, project_id: &str) -> StoreResult<Vec<FindingRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, exchange_id, rule_id, title, severity, category, confidence,
                        description, evidence, remediation, status, actor_name, actor_kind, task_id, created_at_ms
                 FROM findings WHERE project_id = ?1 ORDER BY created_at_ms DESC",
            )
            .map_err(map_db)?;
        let rows = stmt
            .query_map(params![project_id], |r| {
                Ok(FindingRecord {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    exchange_id: r.get(2)?,
                    rule_id: r.get(3)?,
                    title: r.get(4)?,
                    severity: r.get(5)?,
                    category: r.get(6)?,
                    confidence: r.get(7)?,
                    description: r.get(8)?,
                    evidence: r.get(9)?,
                    remediation: r.get(10)?,
                    status: r.get(11)?,
                    actor_name: r.get(12)?,
                    actor_kind: ActorKind::parse(&r.get::<_, String>(13)?),
                    task_id: r.get(14)?,
                    created_at_ms: r.get(15)?,
                })
            })
            .map_err(map_db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_db)?;
        Ok(rows)
    }

    fn list_site_map_findings_page(&self, project_id: &str, scheme: &str, host: &str, port: u16, path_prefix: &str, before: Option<(i64, &str)>, limit: usize) -> StoreResult<Vec<FindingRecord>> {
        let conn = self.lock()?;
        let mut cursor = before.map(|(time, id)| (time, id.to_string()));
        let mut result = Vec::new();
        let limit = limit.clamp(1, 250);
        // Filter normalized paths after the exact-origin join so raw paths with
        // repeated slashes and query text match the Site Map's path rules.
        while result.len() < limit {
            let mut stmt = conn.prepare(
                "SELECT f.id, f.project_id, f.exchange_id, f.rule_id, f.title, f.severity,
                        f.category, f.confidence, f.description, f.evidence, f.remediation,
                        f.status, f.actor_name, f.actor_kind, f.task_id, f.created_at_ms, e.path
                 FROM findings f JOIN exchanges e ON e.id = f.exchange_id AND e.project_id = f.project_id
                 WHERE f.project_id = ?1 AND lower(e.scheme) = lower(?2)
                   AND lower(e.host) = lower(?3) AND e.port = ?4
                   AND (?5 IS NULL OR f.created_at_ms < ?5
                        OR (f.created_at_ms = ?5 AND f.id < ?6))
                 ORDER BY f.created_at_ms DESC, f.id DESC LIMIT ?7"
            ).map_err(map_db)?;
            let timestamp = cursor.as_ref().map(|value| value.0);
            let id = cursor.as_ref().map(|value| value.1.as_str());
            let batch = stmt.query_map(params![project_id, scheme, host, i64::from(port), timestamp, id, 512_i64], |r| {
                Ok((FindingRecord {
                    id: r.get(0)?, project_id: r.get(1)?, exchange_id: r.get(2)?,
                    rule_id: r.get(3)?, title: r.get(4)?, severity: r.get(5)?,
                    category: r.get(6)?, confidence: r.get(7)?, description: r.get(8)?,
                    evidence: r.get(9)?, remediation: r.get(10)?, status: r.get(11)?,
                    actor_name: r.get(12)?, actor_kind: ActorKind::parse(&r.get::<_, String>(13)?),
                    task_id: r.get(14)?, created_at_ms: r.get(15)?,
                }, r.get::<_, String>(16)?))
            }).map_err(map_db)?;
            let mut batch_len = 0;
            for row in batch {
                let (finding, path) = row.map_err(map_db)?;
                batch_len += 1;
                cursor = Some((finding.created_at_ms, finding.id.clone()));
                if spidertron_core::sitemap::path_matches_prefix(&path, path_prefix) {
                    result.push(finding);
                    if result.len() == limit { break; }
                }
            }
            if batch_len < 512 { break; }
        }
        Ok(result)
    }

    fn update_finding_status(&self, project_id: &str, finding_id: &str, status: &str) -> StoreResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE findings SET status = ?1 WHERE id = ?2 AND project_id = ?3",
            params![status, finding_id, project_id],
        )
        .map_err(map_db)?;
        Ok(())
    }

    fn finding_exists(&self, project_id: &str, exchange_id: &str, rule_id: &str) -> StoreResult<bool> {
        let conn = self.lock()?;
        let cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM findings WHERE project_id = ?1 AND exchange_id = ?2 AND rule_id = ?3",
                params![project_id, exchange_id, rule_id],
                |r| r.get(0),
            )
            .map_err(map_db)?;
        Ok(cnt > 0)
    }

    fn record_action(&self, action: &ActionRecord) -> StoreResult<ActionRecord> {
        let conn = self.lock()?;
        let valid_task = sanitize_task_id(&conn, &action.project_id, action.task_id.as_deref());
        let details_json = serde_json::to_string(&action.details).unwrap_or_else(|_| "{}".into());
        conn.execute(
            "INSERT INTO actions (
                id, project_id, actor_name, actor_kind, action_type, task_id,
                target_type, target_id, summary, details_json, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                action.id,
                action.project_id,
                action.actor_name,
                action.actor_kind.as_str(),
                action.action_type,
                valid_task,
                action.target_type,
                action.target_id,
                action.summary,
                details_json,
                action.created_at_ms,
            ],
        )
        .map_err(map_db)?;
        let mut a = action.clone();
        a.task_id = valid_task;
        Ok(a)
    }

    fn list_actions(&self, project_id: &str, filter: &ActionFilter) -> StoreResult<Vec<ActionRecord>> {
        let conn = self.lock()?;
        let limit = if filter.limit == 0 { 200 } else { filter.limit.min(2000) };
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, actor_name, actor_kind, action_type, task_id,
                        target_type, target_id, summary, details_json, created_at_ms
                 FROM actions WHERE project_id = ?1 ORDER BY created_at_ms DESC",
            )
            .map_err(map_db)?;

        let mut out = Vec::new();
        let rows = stmt
            .query_map(params![project_id], |r| {
                let details_s: String = r.get(9)?;
                Ok(ActionRecord {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    actor_name: r.get(2)?,
                    actor_kind: ActorKind::parse(&r.get::<_, String>(3)?),
                    action_type: r.get(4)?,
                    task_id: r.get(5)?,
                    target_type: r.get(6)?,
                    target_id: r.get(7)?,
                    summary: r.get(8)?,
                    details: serde_json::from_str(&details_s).unwrap_or(serde_json::json!({})),
                    created_at_ms: r.get(10)?,
                })
            })
            .map_err(map_db)?;

        for item in rows {
            let act = item.map_err(map_db)?;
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
    }
}

fn bool_to_int(v: bool) -> i64 {
    if v { 1 } else { 0 }
}

fn row_to_project(r: &rusqlite::Row<'_>) -> rusqlite::Result<Project> {
    Ok(Project {
        id: r.get(0)?,
        name: r.get(1)?,
        description: r.get(2)?,
        created_by: r.get(3)?,
        created_at_ms: r.get(4)?,
        updated_at_ms: r.get(5)?,
    })
}

fn row_to_task(r: &rusqlite::Row<'_>) -> rusqlite::Result<TaskRecord> {
    Ok(TaskRecord {
        id: r.get(0)?,
        project_id: r.get(1)?,
        title: r.get(2)?,
        description: r.get(3)?,
        status: r.get(4)?,
        assignee: r.get(5)?,
        external_ref: r.get(6)?,
        created_by: r.get(7)?,
        created_at_ms: r.get(8)?,
        updated_at_ms: r.get(9)?,
    })
}

fn row_to_exchange_summary(r: &rusqlite::Row<'_>) -> rusqlite::Result<ExchangeSummary> {
    let tags_s: String = r.get(24)?;
    Ok(ExchangeSummary {
        id: r.get(0)?,
        project_id: r.get(1)?,
        sequence_num: r.get(2)?,
        scheme: r.get(3)?,
        host: r.get(4)?,
        port: r.get::<_, i64>(5)? as u16,
        method: r.get(6)?,
        path: r.get(7)?,
        query: r.get(8)?,
        http_version: r.get(9)?,
        status_code: r.get::<_, Option<i64>>(10)?.map(|c| c as u16),
        content_type: r.get(11)?,
        req_len: r.get(12)?,
        resp_len: r.get(13)?,
        duration_ms: r.get(14)?,
        source: TrafficSource::parse(&r.get::<_, String>(15)?),
        actor_name: r.get(16)?,
        actor_kind: ActorKind::parse(&r.get::<_, String>(17)?),
        task_id: r.get(18)?,
        parent_exchange_id: r.get(19)?,
        in_scope: r.get::<_, i64>(20)? != 0,
        intercepted: r.get::<_, i64>(21)? != 0,
        modified: r.get::<_, i64>(22)? != 0,
        is_websocket: r.get::<_, i64>(23)? != 0,
        tags: serde_json::from_str(&tags_s).unwrap_or_default(),
        notes: r.get(25)?,
        error_text: r.get(26)?,
        created_at_ms: r.get(27)?,
        attempt_state: r.get(28)?,
        failure_stage: r.get(29)?,
        transforms: serde_json::from_str(&r.get::<_, String>(30)?).unwrap_or_default(),
        truncated: r.get::<_, i64>(31)? != 0,
        attribution_basis: AttributionBasis::parse(&r.get::<_, String>(32)?),
    })
}

fn row_to_replay_session(r: &rusqlite::Row<'_>) -> rusqlite::Result<ReplaySession> {
    let raw: Vec<u8> = r.get(6)?;
    let raw_b64 = STANDARD.encode(&raw);
    let raw_text = String::from_utf8_lossy(&raw).to_string();
    Ok(ReplaySession {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        target_host: r.get(3)?,
        target_port: r.get::<_, i64>(4)? as u16,
        use_tls: r.get::<_, i64>(5)? != 0,
        raw_request: raw,
        raw_request_base64: raw_b64,
        raw_request_text: raw_text,
        auto_content_length: r.get::<_, i64>(7)? != 0,
        source_exchange_id: r.get(8)?,
        actor_name: r.get(9)?,
        actor_kind: ActorKind::parse(&r.get::<_, String>(10)?),
        task_id: r.get(11)?,
        created_at_ms: r.get(12)?,
        updated_at_ms: r.get(13)?,
    })
}

fn row_to_fuzz_job(r: &rusqlite::Row<'_>) -> rusqlite::Result<FuzzJobRecord> {
    let tpl: Vec<u8> = r.get(7)?;
    let tpl_text = String::from_utf8_lossy(&tpl).to_string();
    let sets_s: String = r.get(8)?;
    Ok(FuzzJobRecord {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        target_host: r.get(3)?,
        target_port: r.get::<_, i64>(4)? as u16,
        use_tls: r.get::<_, i64>(5)? != 0,
        attack_mode: AttackMode::parse(&r.get::<_, String>(6)?),
        template_raw: tpl,
        template_text: tpl_text,
        payload_sets: serde_json::from_str(&sets_s).unwrap_or_default(),
        grep_pattern: r.get(9)?,
        concurrency: r.get::<_, i64>(10)? as u32,
        delay_ms: r.get::<_, i64>(11)? as u64,
        auto_content_length: r.get::<_, i64>(12)? != 0,
        status: r.get(13)?,
        total_requests: r.get(14)?,
        completed_requests: r.get(15)?,
        actor_name: r.get(16)?,
        actor_kind: ActorKind::parse(&r.get::<_, String>(17)?),
        task_id: r.get(18)?,
        created_at_ms: r.get(19)?,
        finished_at_ms: r.get(20)?,
    })
}

#[cfg(test)]
#[path = "sqlite_performance_tests.rs"]
mod performance_tests;

#[cfg(test)]
#[path = "sqlite_layout_tests.rs"]
mod layout_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use spidertron_core::attribution::ActorAttribution;

    #[test]
    fn origin_pages_reach_exchanges_older_than_sitemap_snapshot() {
        let store = SqliteStore::open_in_memory().unwrap();
        let project = store.create_project("deep-history", "", "fabian").unwrap();
        {
            let mut conn = store.lock().unwrap();
            let tx = conn.transaction().unwrap();
            let mut insert = tx.prepare(
                "INSERT INTO exchanges (id, project_id, sequence_num, scheme, host, port, method, path, req_len, req_raw, resp_raw, created_at_ms)
                 VALUES (?1, ?2, ?3, 'https', ?4, 443, 'GET', ?5, 0, X'', X'', ?6)"
            ).unwrap();
            for seq in 1..=25_003i64 {
                let host = if seq == 1 || seq == 25_003 { "target.local" } else { "noise.local" };
                let path = if seq == 1 { "/older" } else { "/newer" };
                insert.execute(params![format!("fixture-{seq}"), project.id, seq, host, path, now_ms()]).unwrap();
            }
            drop(insert);
            tx.commit().unwrap();
        }
        assert!(!store.list_exchange_summaries(&project.id, 25_000).unwrap()
            .iter().any(|exchange| exchange.id == "fixture-1"));
        let mut before_sequence = None;
        let mut paged_ids = Vec::new();
        loop {
            let page = store.list_project_exchange_summaries_page(
                &project.id, before_sequence, 1000,
            ).unwrap();
            if page.is_empty() { break; }
            before_sequence = page.last().map(|exchange| exchange.sequence_num);
            paged_ids.extend(page.into_iter().map(|exchange| exchange.id));
        }
        assert_eq!(paged_ids.len(), 25_003);
        assert_eq!(paged_ids.first().map(String::as_str), Some("fixture-25003"));
        assert_eq!(paged_ids.last().map(String::as_str), Some("fixture-1"));
        assert_eq!(paged_ids.iter().collect::<std::collections::HashSet<_>>().len(), 25_003);
        let newest = store.list_origin_exchange_summaries_page(
            &project.id, "https", "target.local", 443, None, 1,
        ).unwrap();
        assert_eq!(newest.len(), 1);
        assert_eq!(newest[0].id, "fixture-25003");
        let older = store.list_origin_exchange_summaries_page(
            &project.id, "https", "target.local", 443, Some(newest[0].sequence_num), 1,
        ).unwrap();
        assert_eq!(older.len(), 1);
        assert_eq!(older[0].id, "fixture-1");
    }

    #[test]
    fn isolates_projects_logs_raw_bytes_and_tracks_attributions_and_tasks() {
        let store = SqliteStore::open_in_memory().unwrap();
        let p1 = store.create_project("target-alpha", "Alpha assessment", "dean").unwrap();
        let p2 = store.create_project("target-beta", "Beta assessment", "dean").unwrap();

        let task = store
            .create_task(&TaskRecord {
                id: new_id(),
                project_id: p1.id.clone(),
                title: "Test IDOR on /api/orders".into(),
                description: "Check object-level auth".into(),
                status: "in_progress".into(),
                assignee: "fabian".into(),
                external_ref: "GH-42".into(),
                created_by: "dean".into(),
                created_at_ms: now_ms(),
                updated_at_ms: now_ms(),
            })
            .unwrap();

        let req_bytes = b"GET /api/orders/1 HTTP/1.1\r\nHost: alpha.local\r\nx-WeiRd: 1\r\n\r\n".to_vec();
        let resp_bytes = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"secret\":123}".to_vec();

        let ex1 = store
            .insert_exchange(&NewExchange {
                id: new_id(),
                project_id: p1.id.clone(),
                scheme: "https".into(),
                host: "alpha.local".into(),
                port: 443,
                method: "GET".into(),
                path: "/api/orders/1".into(),
                query: String::new(),
                http_version: "HTTP/1.1".into(),
                status_code: Some(200),
                content_type: "application/json".into(),
                duration_ms: 12,
                req_raw: req_bytes.clone(),
                resp_raw: resp_bytes.clone(),
                req_original_raw: Vec::new(),
                resp_original_raw: Vec::new(),
                interim_responses_raw: Vec::new(),
                req_headers: vec![],
                resp_headers: vec![],
                source: TrafficSource::Replay,
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task.id.clone())),
                parent_exchange_id: None,
                in_scope: true,
                intercepted: false,
                modified: false,
                is_websocket: false,
                tags: vec!["idor".into()],
                notes: "confirmed".into(),
                error_text: String::new(),
                attempt_state: "completed".into(),
                failure_stage: String::new(),
                transforms: Vec::new(),
                truncated: false,
                created_at_ms: now_ms(),
            })
            .unwrap();

        assert_eq!(ex1.sequence_num, 1);
        assert_eq!(ex1.actor_name, "fabian");
        assert_eq!(ex1.task_id.as_deref(), Some(task.id.as_str()));

        // Project 2 must not see project 1 traffic
        let p2_list = store.list_exchanges(&p2.id, &ExchangeFilter::default()).unwrap();
        assert!(p2_list.is_empty());

        // Exact raw bytes preserved
        let detail = store.get_exchange(&p1.id, &ex1.id).unwrap().unwrap();
        assert_eq!(detail.req_raw, req_bytes);
        assert_eq!(detail.resp_raw, resp_bytes);

        // Filtering by actor, task, and raw body substring works
        let filtered = store
            .list_exchanges(
                &p1.id,
                &ExchangeFilter {
                    actor_name: Some("fabian".into()),
                    task_id: Some(task.id.clone()),
                    search: Some("secret".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, ex1.id);

        // Named action ledger records and filters cleanly
        store
            .record_action(&ActionRecord {
                id: new_id(),
                project_id: p1.id.clone(),
                actor_name: "fabian".into(),
                actor_kind: ActorKind::Agent,
                action_type: "replay.send".into(),
                task_id: Some(task.id.clone()),
                target_type: "exchange".into(),
                target_id: ex1.id.clone(),
                summary: "Replayed /api/orders/1".into(),
                details: serde_json::json!({"status": 200}),
                created_at_ms: now_ms(),
            })
            .unwrap();

        let actions = store
            .list_actions(
                &p1.id,
                &ActionFilter {
                    actor_name: Some("fabian".into()),
                    task_id: Some(task.id.clone()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].action_type, "replay.send");
    }
}
