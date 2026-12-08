use crate::{ExchangeFilter, ExchangeSummary, ProjectStore, SqlDialect, StoreError, StoreResult};
use regex::Regex;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortField {
    Sequence,
    Status,
    Length,
    Duration,
    Host,
    Path,
}

#[derive(Clone, Copy)]
pub struct HistoryOrder {
    field: SortField,
    ascending: bool,
}

impl HistoryOrder {
    pub fn new(field: &str, ascending: bool) -> Self {
        let field = match field.to_ascii_lowercase().as_str() {
            "code" | "status" | "status_code" => SortField::Status,
            "len" | "resp_len" => SortField::Length,
            "time" | "duration" | "duration_ms" => SortField::Duration,
            "host" => SortField::Host,
            "path" => SortField::Path,
            _ => SortField::Sequence,
        };
        Self { field, ascending }
    }

    fn newest_first(self) -> bool {
        self.field == SortField::Sequence && !self.ascending
    }

    fn value(self, row: &ExchangeSummary) -> String {
        match self.field {
            SortField::Sequence => row.sequence_num.to_string(),
            SortField::Status => row.status_code.map(i64::from).unwrap_or(-1).to_string(),
            SortField::Length => row.resp_len.to_string(),
            SortField::Duration => row.duration_ms.to_string(),
            SortField::Host => row.host.clone(),
            SortField::Path => row.path.clone(),
        }
    }

    // Only enum-selected identifiers and operators enter SQL. The last sort
    // value and sequence are bound parameters, including for arbitrary paths.
    pub(crate) fn page_sql(
        self,
        dialect: SqlDialect,
        cursor: Option<&ExchangeSummary>,
    ) -> (String, Option<String>) {
        let (project, limit, high, seq, key, collation) = match dialect {
            SqlDialect::Sqlite => ("?1", "?2", "?3", "?4", "?5", "BINARY"),
            SqlDialect::Postgres => ("$1", "$2", "$3", "$4", "$5", "\"C\""),
        };
        let field = match self.field {
            SortField::Sequence => "sequence_num".into(),
            SortField::Status => "COALESCE(status_code,-1)".into(),
            SortField::Length => "resp_len".into(),
            SortField::Duration => "duration_ms".into(),
            SortField::Host => format!("host COLLATE {collation}"),
            SortField::Path => format!("path COLLATE {collation}"),
        };
        let dir = if self.ascending { "ASC" } else { "DESC" };
        let cmp = if self.ascending { ">" } else { "<" };
        let mut sql = format!("SELECT {SUMMARY_COLUMNS} FROM exchanges WHERE project_id={project} AND sequence_num<={high}");
        let mut value = None;
        if let Some(last) = cursor {
            if self.field == SortField::Sequence {
                sql.push_str(&format!(" AND sequence_num {cmp} {seq}"));
            } else {
                let bound = match self.field {
                    SortField::Host | SortField::Path => format!("CAST({key} AS TEXT)"),
                    _ => format!("CAST(CAST({key} AS TEXT) AS BIGINT)"),
                };
                sql.push_str(&format!(
                    " AND ({field} {cmp} {bound} OR ({field}={bound} AND sequence_num<{seq}))"
                ));
                value = Some(self.value(last));
            }
        }
        sql.push_str(&format!(" ORDER BY {field} {dir}"));
        if self.field != SortField::Sequence {
            sql.push_str(", sequence_num DESC");
        }
        sql.push_str(&format!(" LIMIT {limit}"));
        (sql, value)
    }
}

pub(crate) const SUMMARY_COLUMNS: &str = "id,project_id,sequence_num,scheme,host,port,method,path,query,http_version,
    status_code,content_type,req_len,resp_len,duration_ms,source,actor_name,actor_kind,task_id,parent_exchange_id,
    in_scope,intercepted,modified,is_websocket,tags_json,notes,error_text,created_at_ms,attempt_state,failure_stage,transforms_json,truncated,
    attribution_basis";

/// Keep cursor and status as direct index predicates. Nullable-parameter OR
/// clauses force SQLite to revisit newer entries on deep pages.
pub(crate) fn project_summary_sql(dialect: SqlDialect, cursor: bool, status: bool) -> String {
    let mark = match dialect {
        SqlDialect::Sqlite => "?",
        SqlDialect::Postgres => "$",
    };
    let mut sql = format!("SELECT {SUMMARY_COLUMNS} FROM exchanges WHERE project_id={mark}1");
    if cursor {
        sql.push_str(&format!(" AND sequence_num<{mark}3"));
    }
    if status {
        let n = if cursor { 4 } else { 3 };
        sql.push_str(&format!(" AND status_code={mark}{n}"));
    }
    sql.push_str(&format!(" ORDER BY sequence_num DESC LIMIT {mark}2"));
    sql
}

/// Effective messages used for local search. Original and interim wire copies and
/// base64 export representations are only needed when opening the full detail.
pub struct HistoryText {
    pub req_text: String,
    pub resp_text: String,
    pub req_headers: Vec<spidertron_core::http::RawHeader>,
    pub resp_headers: Vec<spidertron_core::http::RawHeader>,
}

impl HistoryText {
    pub(crate) fn from_columns(
        req: Vec<u8>,
        resp: Vec<u8>,
        req_headers: &str,
        resp_headers: &str,
    ) -> Self {
        fn message(bytes: Vec<u8>) -> String {
            String::from_utf8(bytes)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
        }
        Self {
            req_text: message(req),
            resp_text: message(resp),
            req_headers: serde_json::from_str(req_headers).unwrap_or_default(),
            resp_headers: serde_json::from_str(resp_headers).unwrap_or_default(),
        }
    }
}

enum BodySearch {
    Regex(Regex),
    Text(String),
}

pub struct HistorySearch {
    filter: ExchangeFilter,
    body: Option<BodySearch>,
    order: HistoryOrder,
    high_sequence: Option<i64>,
    cursor: Option<ExchangeSummary>,
    skip: usize,
    limit: usize,
    pub rows: Vec<ExchangeSummary>,
}

impl HistorySearch {
    pub fn new(filter: ExchangeFilter, order: HistoryOrder, limit: usize) -> StoreResult<Self> {
        let body = match filter.search.as_deref().filter(|s| !s.is_empty()) {
            Some(s) if filter.is_regex => {
                Some(BodySearch::Regex(Regex::new(s).map_err(|e| {
                    StoreError::InvalidQuery(format!("invalid regex: {e}"))
                })?))
            }
            Some(s) => Some(BodySearch::Text(s.to_ascii_lowercase())),
            None => None,
        };
        let skip = filter.offset;
        Ok(Self {
            filter,
            body,
            order,
            high_sequence: None,
            cursor: None,
            skip,
            limit,
            rows: Vec::new(),
        })
    }

    /// Process one bounded candidate page. Returns true when the requested
    /// result window is full or no later page can match.
    pub fn read_page<S: ProjectStore + ?Sized>(
        &mut self,
        store: &S,
        project: &str,
        needs_detail: bool,
        accepts: impl Fn(&ExchangeSummary, Option<&HistoryText>) -> bool,
    ) -> StoreResult<bool> {
        let status_bounds = self.filter.status_min.zip(self.filter.status_max);
        if self.rows.len() >= self.limit || status_bounds.is_some_and(|(lo, hi)| lo > hi) {
            return Ok(true);
        }
        let count = self
            .limit
            .saturating_sub(self.rows.len())
            .saturating_add(self.skip)
            .clamp(if self.cursor.is_some() { 32 } else { 1 }, 256);
        let page = if self.order.newest_first() {
            let before = self.cursor.as_ref().map(|s| s.sequence_num);
            if let Some((status, _)) = status_bounds.filter(|(lo, hi)| lo == hi) {
                store.list_status_summaries_page(project, status, before, count)?
            } else {
                store.list_project_exchange_summaries_page(project, before, count)?
            }
        } else {
            if self.high_sequence.is_none() {
                let newest = store.list_project_exchange_summaries_page(project, None, 1)?;
                self.high_sequence = newest.first().map(|s| s.sequence_num);
            }
            let Some(high) = self.high_sequence else {
                return Ok(true);
            };
            store.list_ordered_history_page(
                project,
                self.order,
                high,
                self.cursor.as_ref(),
                count,
            )?
        };
        let exhausted = page.len() < count;
        self.cursor = page.last().cloned();
        for row in page {
            if !matches_metadata(&row, &self.filter) {
                continue;
            }
            let detail = if needs_detail || self.body.is_some() {
                let Some(detail) = store.history_text(project, &row.id)? else {
                    continue;
                };
                Some(detail)
            } else {
                None
            };
            if let (Some(body), Some(d)) = (&self.body, &detail) {
                let matches = match body {
                    BodySearch::Regex(re) => re.is_match(&d.req_text) || re.is_match(&d.resp_text),
                    BodySearch::Text(s) => {
                        d.req_text.to_ascii_lowercase().contains(s)
                            || d.resp_text.to_ascii_lowercase().contains(s)
                    }
                };
                if !matches {
                    continue;
                }
            }
            if !accepts(&row, detail.as_ref()) {
                continue;
            }
            if self.skip > 0 {
                self.skip -= 1;
                continue;
            }
            self.rows.push(row);
            if self.rows.len() == self.limit {
                return Ok(true);
            }
        }
        Ok(exhausted)
    }
}

fn matches_metadata(s: &ExchangeSummary, f: &ExchangeFilter) -> bool {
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
        if !host.is_empty()
            && !s
                .host
                .to_ascii_lowercase()
                .contains(&host.to_ascii_lowercase())
        {
            return false;
        }
    }
    if let Some(ref method) = f.method {
        if !method.is_empty() && !s.method.eq_ignore_ascii_case(method) {
            return false;
        }
    }
    if let Some(ref path) = f.path_contains {
        if !path.is_empty()
            && !s
                .path
                .to_ascii_lowercase()
                .contains(&path.to_ascii_lowercase())
        {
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
    if let Some(ref basis) = f.attribution_basis {
        if !basis.is_empty() && !s.attribution_basis.as_str().eq_ignore_ascii_case(basis.trim()) {
            return false;
        }
    }
    if let Some(ref tid) = f.task_id {
        if !tid.is_empty() && s.task_id.as_deref() != Some(tid.as_str()) {
            return false;
        }
    }
    true
}
