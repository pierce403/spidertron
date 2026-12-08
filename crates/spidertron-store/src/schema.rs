use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SqlDialect {
    Sqlite,
    Postgres,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case")]
pub enum StorageConfig {
    Sqlite { path: PathBuf },
    /// Phase 2 / scale-out PostgreSQL connection seam (schema is already PG-compatible).
    Postgres { database_url: String },
}

impl StorageConfig {
    pub fn sqlite(path: impl Into<PathBuf>) -> Self {
        Self::Sqlite { path: path.into() }
    }
}

pub(crate) const REPORT_RECENCY_INDEX: &str = "CREATE INDEX IF NOT EXISTS idx_crawl_reports_recent
    ON crawl_reports(project_id, created_at_ms DESC, job_id DESC)";

/// Generate standard SQL-92 / PostgreSQL-compatible DDL.
///
/// Portability guarantees:
/// - TEXT UUID primary keys (no SQLite-only AUTOINCREMENT / ROWID reliance)
/// - Explicit BIGINT timestamps & sizes
/// - Binary raw wire columns use `BLOB` (SQLite) / `BYTEA` (PostgreSQL)
/// - Explicit `project_id` foreign key partitioning on every domain table
/// - Named attribution (`actor_name`, `actor_kind`, `task_id`) across traffic & action ledgers
pub fn migration_statements(dialect: SqlDialect) -> Vec<String> {
    let bin = match dialect {
        SqlDialect::Sqlite => "BLOB",
        SqlDialect::Postgres => "BYTEA",
    };

    vec![
        // Node-level key/value metadata (Ed25519 identity, Root CA PEM, schema version)
        "CREATE TABLE IF NOT EXISTS node_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )".to_string(),

        // Top-level Projects isolating all traffic, tasks, findings, rules, and audits
        "CREATE TABLE IF NOT EXISTS projects (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT 'operator',
            created_at_ms BIGINT NOT NULL,
            updated_at_ms BIGINT NOT NULL
        )".to_string(),

        // Project-scoped Tasks linking agent/human requests & actions to work items
        "CREATE TABLE IF NOT EXISTS tasks (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'open',
            assignee TEXT NOT NULL DEFAULT '',
            external_ref TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT 'operator',
            created_at_ms BIGINT NOT NULL,
            updated_at_ms BIGINT NOT NULL
        )".to_string(),

        "CREATE INDEX IF NOT EXISTS idx_tasks_project_status ON tasks(project_id, status, updated_at_ms)".to_string(),

        // Every single outbound request & inbound response across Proxy, Replay, Automate, Scanner, CLI
        exchanges_table(dialect, "exchanges").replacen("CREATE TABLE", "CREATE TABLE IF NOT EXISTS", 1),

        "CREATE INDEX IF NOT EXISTS idx_exchanges_project_seq ON exchanges(project_id, sequence_num)".to_string(),
        "CREATE INDEX IF NOT EXISTS idx_exchanges_project_status_seq ON exchanges(project_id, status_code, sequence_num DESC)".to_string(),
        "CREATE INDEX IF NOT EXISTS idx_exchanges_project_host ON exchanges(project_id, host)".to_string(),
        "CREATE INDEX IF NOT EXISTS idx_exchanges_origin_seq ON exchanges(project_id, scheme, host, port, sequence_num)".to_string(),
        "CREATE INDEX IF NOT EXISTS idx_exchanges_project_actor ON exchanges(project_id, actor_name)".to_string(),
        "CREATE INDEX IF NOT EXISTS idx_exchanges_project_task ON exchanges(project_id, task_id)".to_string(),
        "CREATE INDEX IF NOT EXISTS idx_exchanges_project_source ON exchanges(project_id, source)".to_string(),

        "CREATE TABLE IF NOT EXISTS crawl_reports (
            job_id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            status TEXT NOT NULL,
            created_at_ms BIGINT,
            report_json TEXT NOT NULL
        )".to_string(),
        "CREATE INDEX IF NOT EXISTS idx_crawl_reports_project_status ON crawl_reports(project_id, status)".to_string(),

        // Navigation depth belongs to a crawl, and references the exact stored exchange.
        "CREATE TABLE IF NOT EXISTS crawl_page_captures (
            project_id TEXT NOT NULL,
            job_id TEXT NOT NULL,
            depth INTEGER NOT NULL,
            sequence_num BIGINT NOT NULL,
            PRIMARY KEY (project_id, job_id, depth, sequence_num),
            FOREIGN KEY (project_id, sequence_num) REFERENCES exchanges(project_id, sequence_num) ON DELETE CASCADE
        )".to_string(),

        "CREATE INDEX IF NOT EXISTS idx_crawl_capture_exchange ON crawl_page_captures(project_id, sequence_num)".to_string(),

        // Ordered WebSocket frames linked to their parent HTTP 101 Upgrade exchange
        format!(
            "CREATE TABLE IF NOT EXISTS ws_frames (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                exchange_id TEXT NOT NULL REFERENCES exchanges(id) ON DELETE CASCADE,
                frame_index BIGINT NOT NULL,
                direction TEXT NOT NULL,
                opcode INTEGER NOT NULL,
                fin INTEGER NOT NULL DEFAULT 1,
                payload_raw {bin} NOT NULL,
                payload_text TEXT NOT NULL DEFAULT '',
                modified INTEGER NOT NULL DEFAULT 0,
                dropped INTEGER NOT NULL DEFAULT 0,
                actor_name TEXT NOT NULL DEFAULT 'proxy',
                actor_kind TEXT NOT NULL DEFAULT 'browser',
                task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
                created_at_ms BIGINT NOT NULL
            )"
        ),

        "CREATE INDEX IF NOT EXISTS idx_ws_frames_exchange ON ws_frames(project_id, exchange_id, frame_index)".to_string(),

        // Replay (Repeater) tabs & revision history
        format!(
            "CREATE TABLE IF NOT EXISTS replay_sessions (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                target_host TEXT NOT NULL,
                target_port INTEGER NOT NULL,
                use_tls INTEGER NOT NULL DEFAULT 0,
                raw_request {bin} NOT NULL,
                auto_content_length INTEGER NOT NULL DEFAULT 1,
                source_exchange_id TEXT REFERENCES exchanges(id) ON DELETE SET NULL,
                actor_name TEXT NOT NULL DEFAULT 'operator',
                actor_kind TEXT NOT NULL DEFAULT 'human',
                task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
                created_at_ms BIGINT NOT NULL,
                updated_at_ms BIGINT NOT NULL
            )"
        ),

        "CREATE INDEX IF NOT EXISTS idx_replay_sessions_project ON replay_sessions(project_id, updated_at_ms)".to_string(),

        format!(
            "CREATE TABLE IF NOT EXISTS replay_entries (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                session_id TEXT NOT NULL REFERENCES replay_sessions(id) ON DELETE CASCADE,
                exchange_id TEXT NOT NULL REFERENCES exchanges(id) ON DELETE CASCADE,
                raw_request {bin} NOT NULL,
                raw_response {bin} NOT NULL,
                status_code INTEGER,
                duration_ms BIGINT NOT NULL DEFAULT 0,
                actor_name TEXT NOT NULL DEFAULT 'operator',
                actor_kind TEXT NOT NULL DEFAULT 'human',
                task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
                created_at_ms BIGINT NOT NULL
            )"
        ),

        "CREATE INDEX IF NOT EXISTS idx_replay_entries_session ON replay_entries(project_id, session_id, created_at_ms)".to_string(),

        // Scope rules per project
        "CREATE TABLE IF NOT EXISTS scope_rules (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            rule_type TEXT NOT NULL,
            scheme TEXT NOT NULL DEFAULT '',
            host_pattern TEXT NOT NULL,
            port INTEGER,
            path_pattern TEXT NOT NULL DEFAULT '',
            is_regex INTEGER NOT NULL DEFAULT 0,
            enabled INTEGER NOT NULL DEFAULT 1,
            priority INTEGER NOT NULL DEFAULT 0,
            created_by TEXT NOT NULL DEFAULT 'operator',
            created_at_ms BIGINT NOT NULL
        )".to_string(),

        "CREATE INDEX IF NOT EXISTS idx_scope_rules_project ON scope_rules(project_id, priority)".to_string(),

        // Match & Replace rewrite rules per project
        "CREATE TABLE IF NOT EXISTS rewrite_rules (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            direction TEXT NOT NULL,
            target TEXT NOT NULL,
            match_pattern TEXT NOT NULL,
            replace_value TEXT NOT NULL,
            is_regex INTEGER NOT NULL DEFAULT 0,
            enabled INTEGER NOT NULL DEFAULT 1,
            priority INTEGER NOT NULL DEFAULT 0,
            created_by TEXT NOT NULL DEFAULT 'operator',
            created_at_ms BIGINT NOT NULL
        )".to_string(),

        "CREATE INDEX IF NOT EXISTS idx_rewrite_rules_project ON rewrite_rules(project_id, priority)".to_string(),

        // Automate / Fuzzer jobs & per-iteration results
        format!(
            "CREATE TABLE IF NOT EXISTS fuzz_jobs (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                target_host TEXT NOT NULL,
                target_port INTEGER NOT NULL,
                use_tls INTEGER NOT NULL DEFAULT 0,
                attack_mode TEXT NOT NULL,
                template_raw {bin} NOT NULL,
                payload_sets_json TEXT NOT NULL,
                grep_pattern TEXT NOT NULL DEFAULT '',
                concurrency INTEGER NOT NULL DEFAULT 4,
                delay_ms BIGINT NOT NULL DEFAULT 0,
                auto_content_length INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'running',
                total_requests BIGINT NOT NULL DEFAULT 0,
                completed_requests BIGINT NOT NULL DEFAULT 0,
                actor_name TEXT NOT NULL DEFAULT 'operator',
                actor_kind TEXT NOT NULL DEFAULT 'human',
                task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
                created_at_ms BIGINT NOT NULL,
                finished_at_ms BIGINT
            )"
        ),

        "CREATE INDEX IF NOT EXISTS idx_fuzz_jobs_project ON fuzz_jobs(project_id, created_at_ms)".to_string(),

        "CREATE TABLE IF NOT EXISTS fuzz_results (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            job_id TEXT NOT NULL REFERENCES fuzz_jobs(id) ON DELETE CASCADE,
            exchange_id TEXT REFERENCES exchanges(id) ON DELETE SET NULL,
            iteration BIGINT NOT NULL,
            payloads_json TEXT NOT NULL,
            status_code INTEGER,
            resp_len BIGINT NOT NULL DEFAULT 0,
            word_count BIGINT NOT NULL DEFAULT 0,
            line_count BIGINT NOT NULL DEFAULT 0,
            duration_ms BIGINT NOT NULL DEFAULT 0,
            grep_matched INTEGER NOT NULL DEFAULT 0,
            error_text TEXT NOT NULL DEFAULT '',
            created_at_ms BIGINT NOT NULL
        )".to_string(),

        "CREATE INDEX IF NOT EXISTS idx_fuzz_results_job ON fuzz_results(project_id, job_id, iteration)".to_string(),

        // Passive & Active Scanner findings linked to source exchange evidence
        "CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            exchange_id TEXT REFERENCES exchanges(id) ON DELETE SET NULL,
            rule_id TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            category TEXT NOT NULL,
            confidence TEXT NOT NULL DEFAULT 'medium',
            description TEXT NOT NULL,
            evidence TEXT NOT NULL DEFAULT '',
            remediation TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'open',
            actor_name TEXT NOT NULL DEFAULT 'scanner',
            actor_kind TEXT NOT NULL DEFAULT 'engine',
            task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
            created_at_ms BIGINT NOT NULL
        )".to_string(),

        "CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id, severity, created_at_ms)".to_string(),
        "CREATE INDEX IF NOT EXISTS idx_findings_project_cursor ON findings(project_id, created_at_ms DESC, id DESC)".to_string(),

        // Complete named attribution audit ledger across ALL actions
        "CREATE TABLE IF NOT EXISTS actions (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            actor_name TEXT NOT NULL,
            actor_kind TEXT NOT NULL,
            action_type TEXT NOT NULL,
            task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
            target_type TEXT NOT NULL DEFAULT '',
            target_id TEXT NOT NULL DEFAULT '',
            summary TEXT NOT NULL,
            details_json TEXT NOT NULL DEFAULT '{}',
            created_at_ms BIGINT NOT NULL
        )".to_string(),

        "CREATE INDEX IF NOT EXISTS idx_actions_project_time ON actions(project_id, created_at_ms)".to_string(),
        "CREATE INDEX IF NOT EXISTS idx_actions_project_actor ON actions(project_id, actor_name)".to_string(),
        "CREATE INDEX IF NOT EXISTS idx_actions_project_task ON actions(project_id, task_id)".to_string(),
    ]
}

/// The columns of `exchanges` that hold header lists and wire bytes, in declaration order.
///
/// SQLite stores a row's columns in declaration order and has to walk through a large value
/// to reach any column declared after it. Listings read every column except these, so these
/// are declared last. PostgreSQL stores large values out of line and is indifferent to the
/// order.
pub(crate) const EXCHANGE_WIRE_COLUMNS: [&str; 7] = [
    "req_headers_json",
    "resp_headers_json",
    "interim_resp_json",
    "req_raw",
    "resp_raw",
    "req_original_raw",
    "resp_original_raw",
];

/// The exchanges table as SQLite project files had it before the wire columns were declared
/// last: they sit in the middle of the row.
#[cfg(test)]
pub(crate) const EARLIER_EXCHANGES_TABLE: &str = "CREATE TABLE exchanges (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    sequence_num BIGINT NOT NULL,
    scheme TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL DEFAULT '',
    http_version TEXT NOT NULL DEFAULT 'HTTP/1.1',
    status_code INTEGER,
    content_type TEXT NOT NULL DEFAULT '',
    req_len BIGINT NOT NULL,
    resp_len BIGINT NOT NULL DEFAULT 0,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    req_raw BLOB NOT NULL,
    resp_raw BLOB NOT NULL,
    req_original_raw BLOB NOT NULL DEFAULT X'',
    resp_original_raw BLOB NOT NULL DEFAULT X'',
    interim_resp_json TEXT NOT NULL DEFAULT '[]',
    req_headers_json TEXT NOT NULL DEFAULT '[]',
    resp_headers_json TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL DEFAULT 'proxy',
    actor_name TEXT NOT NULL DEFAULT 'proxy',
    actor_kind TEXT NOT NULL DEFAULT 'browser',
    task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    parent_exchange_id TEXT REFERENCES exchanges(id) ON DELETE SET NULL,
    in_scope INTEGER NOT NULL DEFAULT 1,
    intercepted INTEGER NOT NULL DEFAULT 0,
    modified INTEGER NOT NULL DEFAULT 0,
    is_websocket INTEGER NOT NULL DEFAULT 0,
    tags_json TEXT NOT NULL DEFAULT '[]',
    notes TEXT NOT NULL DEFAULT '',
    error_text TEXT NOT NULL DEFAULT '',
    attempt_state TEXT NOT NULL DEFAULT 'completed',
    failure_stage TEXT NOT NULL DEFAULT '',
    transforms_json TEXT NOT NULL DEFAULT '[]',
    truncated INTEGER NOT NULL DEFAULT 0,
    created_at_ms BIGINT NOT NULL,
    UNIQUE(project_id, sequence_num)
)";

/// The exchanges table of the first release. Later releases added seven columns to it, one
/// `ALTER TABLE` each, which put them after `created_at_ms`.
#[cfg(test)]
pub(crate) const FIRST_EXCHANGES_TABLE: &str = "CREATE TABLE exchanges (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    sequence_num BIGINT NOT NULL,
    scheme TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL DEFAULT '',
    http_version TEXT NOT NULL DEFAULT 'HTTP/1.1',
    status_code INTEGER,
    content_type TEXT NOT NULL DEFAULT '',
    req_len BIGINT NOT NULL,
    resp_len BIGINT NOT NULL DEFAULT 0,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    req_raw BLOB NOT NULL,
    resp_raw BLOB NOT NULL,
    req_headers_json TEXT NOT NULL DEFAULT '[]',
    resp_headers_json TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL DEFAULT 'proxy',
    actor_name TEXT NOT NULL DEFAULT 'proxy',
    actor_kind TEXT NOT NULL DEFAULT 'browser',
    task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    parent_exchange_id TEXT REFERENCES exchanges(id) ON DELETE SET NULL,
    in_scope INTEGER NOT NULL DEFAULT 1,
    intercepted INTEGER NOT NULL DEFAULT 0,
    modified INTEGER NOT NULL DEFAULT 0,
    is_websocket INTEGER NOT NULL DEFAULT 0,
    tags_json TEXT NOT NULL DEFAULT '[]',
    notes TEXT NOT NULL DEFAULT '',
    error_text TEXT NOT NULL DEFAULT '',
    created_at_ms BIGINT NOT NULL,
    UNIQUE(project_id, sequence_num)
)";

/// The `CREATE TABLE` statement of the exchanges table, under `name`.
pub(crate) fn exchanges_table(dialect: SqlDialect, name: &str) -> String {
    let (bin, empty_bin) = match dialect {
        SqlDialect::Sqlite => ("BLOB", "X''"),
        SqlDialect::Postgres => ("BYTEA", "E'\\\\x'"),
    };
    format!(
        "CREATE TABLE {name} (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                sequence_num BIGINT NOT NULL,
                scheme TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                query TEXT NOT NULL DEFAULT '',
                http_version TEXT NOT NULL DEFAULT 'HTTP/1.1',
                status_code INTEGER,
                content_type TEXT NOT NULL DEFAULT '',
                req_len BIGINT NOT NULL,
                resp_len BIGINT NOT NULL DEFAULT 0,
                duration_ms BIGINT NOT NULL DEFAULT 0,
                source TEXT NOT NULL DEFAULT 'proxy',
                actor_name TEXT NOT NULL DEFAULT 'proxy',
                actor_kind TEXT NOT NULL DEFAULT 'browser',
                attribution_basis TEXT NOT NULL DEFAULT 'unknown',
                task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
                parent_exchange_id TEXT REFERENCES exchanges(id) ON DELETE SET NULL,
                in_scope INTEGER NOT NULL DEFAULT 1,
                intercepted INTEGER NOT NULL DEFAULT 0,
                modified INTEGER NOT NULL DEFAULT 0,
                is_websocket INTEGER NOT NULL DEFAULT 0,
                tags_json TEXT NOT NULL DEFAULT '[]',
                notes TEXT NOT NULL DEFAULT '',
                error_text TEXT NOT NULL DEFAULT '',
                attempt_state TEXT NOT NULL DEFAULT 'completed',
                failure_stage TEXT NOT NULL DEFAULT '',
                transforms_json TEXT NOT NULL DEFAULT '[]',
                truncated INTEGER NOT NULL DEFAULT 0,
                created_at_ms BIGINT NOT NULL,
                req_headers_json TEXT NOT NULL DEFAULT '[]',
                resp_headers_json TEXT NOT NULL DEFAULT '[]',
                interim_resp_json TEXT NOT NULL DEFAULT '[]',
                req_raw {bin} NOT NULL,
                resp_raw {bin} NOT NULL,
                req_original_raw {bin} NOT NULL DEFAULT {empty_bin},
                resp_original_raw {bin} NOT NULL DEFAULT {empty_bin},
                UNIQUE(project_id, sequence_num)
            )"
    )
}

/// Additive column upgrades for `exchanges` so pre-PAR-01 SQLite and PostgreSQL databases
/// migrate cleanly in-place without losing existing records.
///
/// Every column here is also declared in [`exchanges_table`], before the message columns and
/// with the same definition: `ALTER TABLE` appends it after them in an existing SQLite file,
/// and the one-time rebuild that moves the message columns last refuses a table whose column
/// set differs from the current definition.
pub fn exchange_upgrade_columns(dialect: SqlDialect) -> Vec<(&'static str, String)> {
    let (bin, empty_bin) = match dialect {
        SqlDialect::Sqlite => ("BLOB", "X''"),
        SqlDialect::Postgres => ("BYTEA", "E'\\\\x'"),
    };
    vec![
        (
            "req_original_raw",
            format!("{bin} NOT NULL DEFAULT {empty_bin}"),
        ),
        (
            "resp_original_raw",
            format!("{bin} NOT NULL DEFAULT {empty_bin}"),
        ),
        ("interim_resp_json", "TEXT NOT NULL DEFAULT '[]'".to_string()),
        (
            "attempt_state",
            "TEXT NOT NULL DEFAULT 'completed'".to_string(),
        ),
        ("failure_stage", "TEXT NOT NULL DEFAULT ''".to_string()),
        ("transforms_json", "TEXT NOT NULL DEFAULT '[]'".to_string()),
        ("truncated", "INTEGER NOT NULL DEFAULT 0".to_string()),
        // How the actor of the row was established. Rows written before the column existed
        // read back as `unknown`; they are never rewritten to look verified.
        ("attribution_basis", "TEXT NOT NULL DEFAULT 'unknown'".to_string()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ddl_is_postgres_and_sqlite_compatible() {
        let sqlite_sql = migration_statements(SqlDialect::Sqlite).join("\n");
        let pg_sql = migration_statements(SqlDialect::Postgres).join("\n");

        assert!(!sqlite_sql.contains("AUTOINCREMENT"));
        assert!(!sqlite_sql.contains("WITHOUT ROWID"));
        assert!(sqlite_sql.contains("req_raw BLOB NOT NULL"));
        assert!(pg_sql.contains("req_raw BYTEA NOT NULL"));
        assert!(!pg_sql.contains("BLOB"));
    }
}
