use crate::models::*;
use spidertron_core::rewrite::RewriteRule;
use spidertron_core::scope::ScopeRule;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("invalid query: {0}")]
    InvalidQuery(String),
}

pub type StoreResult<T> = Result<T, StoreError>;

/// Backend-agnostic project-scoped persistence contract.
/// Implemented on SQLite in Phase 1; designed so a PostgreSQL backend drops in cleanly later.
pub trait ProjectStore: Send + Sync {
    fn backend_name(&self) -> &'static str;

    // Node metadata (identity, CA cert/key, settings)
    fn save_crawl_report(&self, project: &str, id: &str, status: &str, json: &str) -> StoreResult<()> {
        self.save_crawl_report_at(project, id, status, crate::report_created_at(json), json)
    }
    fn save_crawl_report_at(&self, project: &str, id: &str, status: &str, created_at_ms: i64, json: &str) -> StoreResult<()>;
    fn crawl_report(&self, project: &str, id: &str) -> StoreResult<Option<String>>;
    fn crawl_reports(&self, project: &str, running_only: bool) -> StoreResult<Vec<(String, String)>>;

    fn recent_crawl_reports(&self, project: &str, limit: i64, offset: i64) -> StoreResult<Vec<(String, String)>>;

    fn get_meta(&self, key: &str) -> StoreResult<Option<String>>;
    fn set_meta(&self, key: &str, value: &str) -> StoreResult<()>;

    // Projects
    fn create_project(&self, name: &str, description: &str, created_by: &str) -> StoreResult<Project>;
    fn get_project(&self, id: &str) -> StoreResult<Option<Project>>;
    fn get_project_by_name(&self, name: &str) -> StoreResult<Option<Project>>;
    fn list_projects(&self) -> StoreResult<Vec<Project>>;

    // Tasks
    fn create_task(&self, task: &TaskRecord) -> StoreResult<TaskRecord>;
    fn update_task(&self, project_id: &str, task_id: &str, status: Option<&str>, assignee: Option<&str>, title: Option<&str>, description: Option<&str>, external_ref: Option<&str>) -> StoreResult<TaskRecord>;
    fn get_task(&self, project_id: &str, task_id: &str) -> StoreResult<Option<TaskRecord>>;
    fn list_tasks(&self, project_id: &str) -> StoreResult<Vec<TaskRecord>>;

    // Exchanges (complete outbound + inbound traffic log)
    fn insert_exchange(&self, ex: &NewExchange) -> StoreResult<ExchangeSummary>;
    fn get_exchange(&self, project_id: &str, exchange_id: &str) -> StoreResult<Option<ExchangeDetail>>;
    fn history_text(&self, project: &str, id: &str) -> StoreResult<Option<crate::HistoryText>>;
    fn list_ordered_history_page(
        &self,
        project_id: &str,
        order: crate::HistoryOrder,
        high: i64,
        cursor: Option<&ExchangeSummary>,
        count: usize,
    ) -> StoreResult<Vec<ExchangeSummary>>;
    fn list_exchanges(
        &self,
        project_id: &str,
        filter: &ExchangeFilter,
    ) -> StoreResult<Vec<ExchangeSummary>> {
        let limit = if filter.limit == 0 {
            200
        } else {
            filter.limit.min(5000)
        };
        let mut search = crate::HistorySearch::new(
            filter.clone(),
            crate::HistoryOrder::new("seq", false),
            limit,
        )?;
        while !search.read_page(self, project_id, false, |_, _| true)? {}
        Ok(search.rows)
    }

    fn list_exchange_summaries(&self, project_id: &str, limit: usize) -> StoreResult<Vec<ExchangeSummary>>;
    /// Newest-first page for one HTTP status. The sequence cursor is exclusive.
    fn list_status_summaries_page(&self, project: &str, status: u16, before: Option<i64>, limit: usize) -> StoreResult<Vec<ExchangeSummary>>;
    /// Newest-first project page with an exclusive sequence cursor.
    fn list_project_exchange_summaries_page(&self, project_id: &str, before_sequence: Option<i64>, limit: usize) -> StoreResult<Vec<ExchangeSummary>>;
    /// Next 1,000 exchange IDs in chronological order inside a migration snapshot.
    fn migration_exchange_ids(
        &self,
        project_id: &str,
        after_sequence: i64,
        through_sequence: i64,
    ) -> StoreResult<Vec<(i64, String)>>;
    /// Newest-first origin page; `before_sequence` is an exclusive cursor.
    fn list_origin_exchange_summaries_page(&self, project_id: &str, scheme: &str, host: &str, port: u16, before_sequence: Option<i64>, limit: usize) -> StoreResult<Vec<ExchangeSummary>>;
    /// Atomically merge migrated reports and depth links if the destination metadata is unchanged.
    fn save_migrated_crawl_reports(
        &self,
        project_id: &str,
        previous: Option<&str>,
        json: &str,
        captures: &[(String, u32, i64)],
    ) -> StoreResult<()> {
        self.save_migrated_crawl_report_rows(project_id, previous, json, &[], captures)
    }
    fn save_migrated_crawl_report_rows(
        &self,
        project_id: &str,
        previous: Option<&str>,
        json: &str,
        snapshots: &[(String, String, String)],
        captures: &[(String, u32, i64)],
    ) -> StoreResult<()>;
    fn index_crawl_capture(&self, project_id: &str, job_id: &str, depth: u32, sequence_num: i64) -> StoreResult<()>;
    fn list_crawl_captures(&self, project_id: &str, job_id: &str, depth: u32, after: i64, limit: usize) -> StoreResult<Vec<CrawlPageCapture>>;
    fn update_exchange_annotation(&self, project_id: &str, exchange_id: &str, tags: &[String], notes: &str) -> StoreResult<()>;

    // WebSocket frames
    fn insert_ws_frame(&self, frame: &WsFrameRecord) -> StoreResult<WsFrameRecord>;
    fn list_ws_frames(&self, project_id: &str, exchange_id: &str) -> StoreResult<Vec<WsFrameRecord>>;

    // Replay sessions & entries
    fn create_replay_session(&self, session: &ReplaySession) -> StoreResult<ReplaySession>;
    fn update_replay_session(&self, session: &ReplaySession) -> StoreResult<ReplaySession>;
    fn get_replay_session(&self, project_id: &str, session_id: &str) -> StoreResult<Option<ReplaySession>>;
    fn list_replay_sessions(&self, project_id: &str) -> StoreResult<Vec<ReplaySession>>;
    fn delete_replay_session(&self, project_id: &str, session_id: &str) -> StoreResult<()>;
    fn insert_replay_entry(&self, entry: &ReplayEntry) -> StoreResult<ReplayEntry>;
    fn list_replay_entries(&self, project_id: &str, session_id: &str) -> StoreResult<Vec<ReplayEntry>>;

    // Scope & Match/Replace rules
    fn upsert_scope_rule(&self, rule: &ScopeRule, created_by: &str) -> StoreResult<ScopeRule>;
    fn list_scope_rules(&self, project_id: &str) -> StoreResult<Vec<ScopeRule>>;
    fn delete_scope_rule(&self, project_id: &str, rule_id: &str) -> StoreResult<()>;

    fn upsert_rewrite_rule(&self, rule: &RewriteRule, created_by: &str) -> StoreResult<RewriteRule>;
    fn list_rewrite_rules(&self, project_id: &str) -> StoreResult<Vec<RewriteRule>>;
    fn delete_rewrite_rule(&self, project_id: &str, rule_id: &str) -> StoreResult<()>;

    // Automate / Fuzzer jobs & results
    fn insert_fuzz_job(&self, job: &FuzzJobRecord) -> StoreResult<FuzzJobRecord>;
    fn update_fuzz_job_progress(&self, project_id: &str, job_id: &str, status: &str, completed: i64, finished_at_ms: Option<i64>) -> StoreResult<()>;
    fn get_fuzz_job(&self, project_id: &str, job_id: &str) -> StoreResult<Option<FuzzJobRecord>>;
    fn list_fuzz_jobs(&self, project_id: &str) -> StoreResult<Vec<FuzzJobRecord>>;
    fn insert_fuzz_result(&self, res: &FuzzResultRecord) -> StoreResult<FuzzResultRecord>;
    fn list_fuzz_results(&self, project_id: &str, job_id: &str) -> StoreResult<Vec<FuzzResultRecord>>;

    // Scanner findings
    fn insert_finding(&self, finding: &FindingRecord) -> StoreResult<FindingRecord>;
    fn list_findings(&self, project_id: &str) -> StoreResult<Vec<FindingRecord>>;
    /// Newest-first findings linked to exchanges under an exact origin and path branch.
    /// The `(created_at_ms, id)` cursor is exclusive and resolves timestamp ties.
    fn list_site_map_findings_page(&self, project_id: &str, scheme: &str, host: &str, port: u16, path_prefix: &str, before: Option<(i64, &str)>, limit: usize) -> StoreResult<Vec<FindingRecord>>;
    fn update_finding_status(&self, project_id: &str, finding_id: &str, status: &str) -> StoreResult<()>;
    fn finding_exists(&self, project_id: &str, exchange_id: &str, rule_id: &str) -> StoreResult<bool>;

    // Named attribution action audit ledger
    fn record_action(&self, action: &ActionRecord) -> StoreResult<ActionRecord>;
    fn list_actions(&self, project_id: &str, filter: &ActionFilter) -> StoreResult<Vec<ActionRecord>>;
}
