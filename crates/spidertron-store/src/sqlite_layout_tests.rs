//! The wire columns of `exchanges` are declared last, and a project file that has them
//! earlier is rebuilt once when it is opened.

use super::*;
use crate::schema::{EARLIER_EXCHANGES_TABLE, EXCHANGE_WIRE_COLUMNS, FIRST_EXCHANGES_TABLE};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, ActorKind, AttributionBasis, TrafficSource};
use spidertron_core::ws::WsDirection;

/// A project file in its own temporary directory, removed with the value.
struct TempProject(std::path::PathBuf);

impl TempProject {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let unique = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("spidertron-layout-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> std::path::PathBuf {
        self.0.join("project.db")
    }

    /// Opens the file as a version before the layout change did.
    fn open_in_earlier_layout(&self) -> SqliteStore {
        earlier_layout(Connection::open(self.path()).unwrap())
    }
}

impl Drop for TempProject {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Creates the exchanges table as it used to be, then everything else as it is now.
pub(super) fn earlier_layout(conn: Connection) -> SqliteStore {
    if table_columns(&conn, "exchanges").unwrap().is_empty() {
        conn.execute(EARLIER_EXCHANGES_TABLE, []).unwrap();
    }
    SqliteStore::init_conn_with(conn, false).unwrap()
}

fn wire_columns_are_last(store: &SqliteStore) -> bool {
    let columns = table_columns(&store.lock().unwrap(), "exchanges").unwrap();
    let first_wire = columns.iter().position(is_wire_column).unwrap();
    columns.len() - first_wire == EXCHANGE_WIRE_COLUMNS.len() && super::wire_columns_are_last(&columns)
}

fn strings(store: &SqliteStore, sql: &str) -> Vec<String> {
    let conn = store.lock().unwrap();
    let mut statement = conn.prepare(sql).unwrap();
    let rows = statement.query_map([], |row| row.get::<_, rusqlite::types::Value>(0)).unwrap();
    rows.map(|value| match value.unwrap() {
        rusqlite::types::Value::Text(text) => text,
        other => format!("{other:?}"),
    })
    .collect()
}

/// Every row of every table as SQL literals. Columns are taken in name order, so one table
/// in two layouts gives the same lines.
fn dump(store: &SqliteStore) -> Vec<String> {
    let mut lines = Vec::new();
    for table in strings(store, "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name") {
        let mut columns = table_columns(&store.lock().unwrap(), &table).unwrap();
        columns.sort();
        let values: Vec<String> = columns.iter().map(|column| format!("quote({column})")).collect();
        // Exchanges keep their row identifiers through a rebuild.
        let row = if table == "exchanges" { "rowid || ' ' || " } else { "" };
        lines.extend(strings(store, &format!("SELECT '{table} ' || {row}{} FROM {table} ORDER BY 1", values.join(" || ',' || "))));
    }
    lines
}

fn exchange(project_id: &str, path: &str, response: Vec<u8>) -> NewExchange {
    NewExchange {
        id: new_id(),
        project_id: project_id.into(),
        scheme: "http".into(),
        host: "fixture.invalid".into(),
        port: 8080,
        method: "GET".into(),
        path: path.into(),
        query: "a=1&b=%ff".into(),
        http_version: "HTTP/1.1".into(),
        status_code: Some(200),
        content_type: "application/octet-stream".into(),
        duration_ms: 12,
        req_raw: format!("GET {path}?a=1&b=%ff HTTP/1.1\r\nHost: fixture.invalid\r\nX-Dup: 1\r\nx-dup: 2\r\n\r\n").into_bytes(),
        resp_raw: response,
        req_original_raw: b"GET http://fixture.invalid/ HTTP/1.1\r\n\r\n\x00\xff".to_vec(),
        resp_original_raw: b"HTTP/1.1 200 OK\r\n\r\n\xfe".to_vec(),
        interim_responses_raw: vec![b"HTTP/1.1 103 Early Hints\r\n\r\n".to_vec()],
        req_headers: Vec::new(),
        resp_headers: Vec::new(),
        source: TrafficSource::Replay,
        attribution: ActorAttribution::new("fabian", ActorKind::Agent, None),
        parent_exchange_id: None,
        in_scope: false,
        intercepted: true,
        modified: true,
        is_websocket: false,
        tags: vec!["one".into(), "two words".into()],
        notes: "note with 'quotes' and \u{e9}".into(),
        error_text: String::new(),
        attempt_state: "completed".into(),
        failure_stage: String::new(),
        transforms: vec!["rewrite.rule".into()],
        truncated: true,
        created_at_ms: now_ms(),
    }
}

/// Adds the row shapes the compliance fixture does not have, and returns a project and an
/// exchange that other rows refer to.
fn add_varied_rows(store: &SqliteStore) -> (String, ExchangeSummary) {
    let project = store.create_project(&format!("layout-{}", new_id()), "", "fabian").unwrap();
    // A response that needs dozens of overflow pages, with every byte value in it.
    let large: Vec<u8> = (0..300_000u32).map(|n| (n % 251) as u8).collect();
    let parent = store.insert_exchange(&exchange(&project.id, "/large", large)).unwrap();
    let removed = store.insert_exchange(&exchange(&project.id, "/removed", Vec::new())).unwrap();
    let mut child = exchange(&project.id, "/child", Vec::new());
    child.parent_exchange_id = Some(parent.id.clone());
    child.is_websocket = true;
    store.insert_exchange(&child).unwrap();
    // A row deleted from between two others leaves a gap in the row identifiers, which a
    // rebuild has to keep.
    store.lock().unwrap().execute("DELETE FROM exchanges WHERE id = ?1", [&removed.id]).unwrap();
    // An attempt that never got a response has no status.
    let mut failed = exchange(&project.id, "/failed", Vec::new());
    failed.status_code = None;
    failed.error_text = "connection refused".into();
    failed.attempt_state = "failed".into();
    failed.failure_stage = "connect".into();
    store.insert_exchange(&failed).unwrap();
    for (frame_index, payload) in [b"\x00\xffping".to_vec(), Vec::new()].into_iter().enumerate() {
        store.insert_ws_frame(&WsFrameRecord {
            id: new_id(),
            project_id: project.id.clone(),
            exchange_id: parent.id.clone(),
            frame_index: frame_index as i64,
            direction: WsDirection::ServerToClient,
            opcode: 2,
            fin: true,
            payload_base64: String::new(),
            payload_text: String::new(),
            payload_raw: payload,
            modified: false,
            dropped: false,
            actor_name: "fabian".into(),
            actor_kind: ActorKind::Agent,
            task_id: None,
            created_at_ms: now_ms(),
        }).unwrap();
    }
    // Several times the rows that one step of a rebuild moves.
    for n in 0..400 {
        store.insert_exchange(&exchange(&project.id, &format!("/bulk/{n}"), vec![n as u8; 20_000])).unwrap();
    }
    store.index_crawl_capture(&project.id, "layout-job", 1, parent.sequence_num).unwrap();
    store.insert_finding(&FindingRecord {
        id: new_id(), project_id: project.id.clone(), exchange_id: Some(parent.id.clone()),
        rule_id: "fixture.layout".into(), title: "Layout finding".into(),
        severity: "low".into(), category: "fixture".into(), confidence: "high".into(),
        description: String::new(), evidence: String::new(), remediation: String::new(),
        status: "open".into(), actor_name: "fabian".into(),
        actor_kind: ActorKind::Agent, task_id: None, created_at_ms: now_ms(),
    }).unwrap();
    (project.id, parent)
}

fn number(store: &SqliteStore, sql: &str) -> i64 {
    store.lock().unwrap().query_row(sql, [], |row| row.get(0)).unwrap()
}

#[test]
fn a_new_project_file_declares_the_wire_columns_last() {
    let store = SqliteStore::open_in_memory().unwrap();
    assert!(wire_columns_are_last(&store));
    // The earlier definition differs from the current one only in the order of its columns.
    let earlier = earlier_layout(Connection::open_in_memory().unwrap());
    assert!(!wire_columns_are_last(&earlier));
    let sorted = |store: &SqliteStore| {
        let mut columns = strings(store, "SELECT name || ' ' || type || ' ' || \"notnull\" || ' ' || quote(dflt_value) || ' ' || pk FROM pragma_table_info('exchanges')");
        columns.sort();
        columns
    };
    assert_eq!(sorted(&store), sorted(&earlier));
}

#[test]
fn a_project_file_in_the_earlier_layout_is_rebuilt_once_with_every_row_intact() {
    let file = TempProject::new();
    let (before, project_id, parent) = {
        let store = file.open_in_earlier_layout();
        crate::compliance_tests::run_store_compliance(&store);
        let (project_id, parent) = add_varied_rows(&store);
        assert!(!wire_columns_are_last(&store));
        (dump(&store), project_id, parent)
    };
    for table in ["exchanges ", "crawl_page_captures ", "findings ", "ws_frames ", "tasks ", "scope_rules "] {
        assert!(before.iter().any(|line| line.starts_with(table)), "the fixture has no rows in {table}");
    }
    assert_eq!(before.iter().filter(|line| line.starts_with("exchanges ")).count(), 404);
    let size_before = std::fs::metadata(file.path()).unwrap().len();

    let store = SqliteStore::open(file.path()).unwrap();
    assert!(wire_columns_are_last(&store));
    assert!(dump(&store) == before, "a row changed in the rebuild");
    // Enforcement is back on, nothing dangles, and the file is sound.
    assert_eq!(number(&store, "PRAGMA foreign_keys"), 1);
    assert_eq!(number(&store, "SELECT COUNT(*) FROM pragma_foreign_key_check"), 0);
    assert_eq!(strings(&store, "PRAGMA integrity_check"), ["ok"]);
    let indexes = |store: &SqliteStore| strings(store, "SELECT name || ' ' || coalesce(sql, '') FROM sqlite_schema WHERE type = 'index' ORDER BY name");
    assert_eq!(indexes(&store), indexes(&SqliteStore::open_in_memory().unwrap()));
    // The copy does not stay behind in the write-ahead log, and the file did not grow to
    // hold the messages twice.
    let log = std::fs::metadata(file.path().with_extension("db-wal")).map(|log| log.len()).unwrap_or(0);
    assert!(log < 64 * 1024, "{log} bytes of write-ahead log");
    let size = std::fs::metadata(file.path()).unwrap().len();
    assert!(size < size_before + size_before / 2, "{size_before} bytes became {size}");

    // The store reads and writes the rebuilt table as it did the earlier one.
    let detail = store.get_exchange(&project_id, &parent.id).unwrap().unwrap();
    assert_eq!(detail.resp_raw, (0..300_000u32).map(|n| (n % 251) as u8).collect::<Vec<u8>>());
    assert_eq!(detail.summary.tags, ["one", "two words"]);
    let next = store.insert_exchange(&exchange(&project_id, "/after", b"HTTP/1.1 204 No Content\r\n\r\n".to_vec())).unwrap();
    assert_eq!(next.sequence_num, parent.sequence_num + 404);
    assert!(store.insert_exchange(&NewExchange { id: parent.id.clone(), ..exchange(&project_id, "/duplicate", Vec::new()) }).is_err());
    // Rows in other tables still follow the exchange they refer to.
    assert_eq!(store.list_ws_frames(&project_id, &parent.id).unwrap().len(), 2);
    store.lock().unwrap().execute("DELETE FROM exchanges WHERE id = ?1", [&parent.id]).unwrap();
    assert!(store.list_ws_frames(&project_id, &parent.id).unwrap().is_empty());
    assert!(store.list_crawl_captures(&project_id, "layout-job", 1, 0, 5).unwrap().is_empty());
    let finding = store.list_findings(&project_id).unwrap();
    assert_eq!(finding.iter().map(|finding| finding.exchange_id.clone()).collect::<Vec<_>>(), [None]);
    assert_eq!(number(&store, "SELECT COUNT(*) FROM exchanges WHERE parent_exchange_id IS NOT NULL"), 0);

    // Opening the file again finds nothing to do.
    let (rows, version) = (dump(&store), number(&store, "PRAGMA schema_version"));
    drop(store);
    let store = SqliteStore::open(file.path()).unwrap();
    assert_eq!(number(&store, "PRAGMA schema_version"), version);
    assert!(dump(&store) == rows);
}

/// A file as the first release wrote it: three exchanges whose rows end at `created_at_ms`,
/// and whose project does not exist yet.
fn first_release_file(file: &TempProject) -> Connection {
    let conn = Connection::open(file.path()).unwrap();
    // The other tables come with the store. Until then nothing can check these references.
    conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
    conn.execute(FIRST_EXCHANGES_TABLE, []).unwrap();
    for seq in 1..=3i64 {
        conn.execute(
            "INSERT INTO exchanges (id, project_id, sequence_num, scheme, host, port, method, path,
                status_code, req_len, resp_len, req_raw, resp_raw, notes, created_at_ms)
             VALUES (?1, 'first-project', ?2, 'https', 'fixture.invalid', 443, 'GET', '/first',
                200, 4, ?3, X'00FF0102', zeroblob(?3), 'kept', ?2)",
            params![format!("first-{seq}"), seq, 70_000 * seq],
        ).unwrap();
    }
    conn
}

fn add_first_project(store: &SqliteStore) {
    store.lock().unwrap()
        .execute("INSERT INTO projects (id, name, created_at_ms, updated_at_ms) VALUES ('first-project', 'first', 1, 1)", [])
        .unwrap();
}

#[test]
fn a_project_file_from_the_first_release_gains_its_columns_and_is_rebuilt() {
    // Opened without the rebuild, as the releases between the first and the layout change
    // did, the file gains its columns after `created_at_ms` and keeps its layout.
    let through_a_release = TempProject::new();
    let before = {
        let store = earlier_layout(first_release_file(&through_a_release));
        add_first_project(&store);
        let columns = table_columns(&store.lock().unwrap(), "exchanges").unwrap();
        assert_eq!(columns[columns.len() - 9..], ["created_at_ms", "req_original_raw", "resp_original_raw", "interim_resp_json", "attempt_state", "failure_stage", "transforms_json", "truncated", "attribution_basis"]);
        assert!(!wire_columns_are_last(&store));
        dump(&store)
    };
    let store = SqliteStore::open(through_a_release.path()).unwrap();
    assert!(wire_columns_are_last(&store));
    assert!(dump(&store) == before, "a row changed in the rebuild");

    // Opened by this release directly, it gains the columns and is rebuilt in one opening.
    // Its three rows refer to a project that is not there, before and after.
    let direct = TempProject::new();
    drop(first_release_file(&direct));
    let store = SqliteStore::open(direct.path()).unwrap();
    assert!(wire_columns_are_last(&store));
    assert_eq!(number(&store, "SELECT COUNT(*) FROM pragma_foreign_key_check"), 3);
    add_first_project(&store);
    assert_eq!(number(&store, "SELECT COUNT(*) FROM pragma_foreign_key_check"), 0);
    assert!(dump(&store) == before, "the two ways to this release differ");

    // Rows written before a column existed read as its default.
    let detail = store.get_exchange("first-project", "first-2").unwrap().unwrap();
    assert_eq!((detail.resp_raw.len(), detail.req_raw.as_slice()), (140_000, &b"\x00\xff\x01\x02"[..]));
    assert_eq!((detail.summary.attempt_state.as_str(), detail.summary.notes.as_str(), detail.summary.truncated), ("completed", "kept", false));
    assert!(detail.req_original_raw.is_empty() && detail.interim_responses_raw.is_empty());
    assert_eq!(detail.summary.attribution_basis, AttributionBasis::Unknown);
    let next = store.insert_exchange(&exchange("first-project", "/after", Vec::new())).unwrap();
    assert_eq!(next.sequence_num, 4);
}

/// A file as the last release before the attribution basis wrote it: the message columns are
/// already last and the basis column is not there.
#[test]
fn a_project_file_from_before_the_attribution_basis_gains_it_without_changing_a_row() {
    let file = TempProject::new();
    let released: String = crate::schema::exchanges_table(SqlDialect::Sqlite, "exchanges")
        .lines()
        .filter(|line| !line.contains("attribution_basis"))
        .collect::<Vec<_>>()
        .join("\n");
    let row_sql = "SELECT rowid || ' ' || quote(id) || quote(actor_name) || quote(actor_kind) || quote(source) || quote(req_raw) || quote(resp_raw) || quote(notes) FROM exchanges ORDER BY rowid";
    let rows_before = {
        let conn = Connection::open(file.path()).unwrap();
        conn.execute(&released, []).unwrap();
        // Everything else as it is now. The exchanges table exists, so it is left alone.
        for statement in migration_statements(SqlDialect::Sqlite) {
            conn.execute(&statement, []).unwrap();
        }
        let columns = table_columns(&conn, "exchanges").unwrap();
        assert!(!columns.contains(&"attribution_basis".to_string()) && super::wire_columns_are_last(&columns));
        conn.execute("INSERT INTO projects (id, name, created_at_ms, updated_at_ms) VALUES ('released-project', 'released', 1, 1)", []).unwrap();
        for seq in 1..=3i64 {
            conn.execute(
                "INSERT INTO exchanges (id, project_id, sequence_num, scheme, host, port, method, path,
                    status_code, req_len, resp_len, source, actor_name, actor_kind, req_raw, resp_raw, notes, created_at_ms)
                 VALUES (?1, 'released-project', ?2, 'https', 'fixture.invalid', 443, 'GET', '/released',
                    200, 4, ?3, 'proxy', 'browser', 'browser', X'00FF0102', zeroblob(?3), 'kept', ?2)",
                params![format!("released-{seq}"), seq, 70_000 * seq],
            ).unwrap();
        }
        let mut statement = conn.prepare(row_sql).unwrap();
        let rows = statement.query_map([], |row| row.get::<_, String>(0)).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(rows.len(), 3);
        rows
    };

    // Opening it adds the column, which lands after the message columns, and the one-time
    // rebuild moves it in front of them again.
    let store = SqliteStore::open(file.path()).unwrap();
    assert!(wire_columns_are_last(&store));
    let fresh = SqliteStore::open_in_memory().unwrap();
    assert_eq!(
        table_columns(&store.lock().unwrap(), "exchanges").unwrap(),
        table_columns(&fresh.lock().unwrap(), "exchanges").unwrap(),
    );
    assert_eq!(strings(&store, row_sql), rows_before);
    assert_eq!(number(&store, "SELECT COUNT(*) FROM pragma_foreign_key_check"), 0);
    assert_eq!(strings(&store, "PRAGMA integrity_check"), ["ok"]);

    // History is not rewritten: the old rows keep their actor and read as `unknown`.
    assert_eq!(number(&store, "SELECT COUNT(*) FROM exchanges WHERE attribution_basis = 'unknown'"), 3);
    let old = store.get_exchange("released-project", "released-2").unwrap().unwrap();
    assert_eq!((old.summary.actor_name.as_str(), old.summary.actor_kind.clone()), ("browser", ActorKind::Browser));
    assert_eq!(old.summary.attribution_basis, AttributionBasis::Unknown);
    assert_eq!(old.resp_raw.len(), 140_000);
    let listed = store.list_project_exchange_summaries_page("released-project", None, 10).unwrap();
    assert!(listed.len() == 3 && listed.iter().all(|row| row.attribution_basis == AttributionBasis::Unknown));

    // A row written now carries its basis next to them.
    let mut new = exchange("released-project", "/after", Vec::new());
    new.attribution = ActorAttribution::proxy_default(None);
    let new = store.insert_exchange(&new).unwrap();
    assert_eq!((new.sequence_num, new.attribution_basis), (4, AttributionBasis::Unauthenticated));
    assert_eq!(store.get_exchange("released-project", &new.id).unwrap().unwrap().summary.attribution_basis, AttributionBasis::Unauthenticated);

    // Opening the file again finds nothing to do.
    let version = number(&store, "PRAGMA schema_version");
    drop(store);
    let store = SqliteStore::open(file.path()).unwrap();
    assert_eq!(number(&store, "PRAGMA schema_version"), version);
    assert_eq!(number(&store, "SELECT COUNT(*) FROM exchanges"), 4);
}

#[test]
fn a_table_that_cannot_be_rebuilt_safely_is_left_as_it_is() {
    // A column from a later version would not survive a copy into the current definition.
    let file = TempProject::new();
    let before = {
        let store = file.open_in_earlier_layout();
        add_varied_rows(&store);
        store.lock().unwrap().execute("ALTER TABLE exchanges ADD COLUMN from_a_later_version TEXT NOT NULL DEFAULT 'kept'", []).unwrap();
        dump(&store)
    };
    let store = SqliteStore::open(file.path()).unwrap();
    assert!(!wire_columns_are_last(&store));
    assert!(dump(&store) == before);
    assert_eq!(number(&store, "PRAGMA foreign_keys"), 1);
    let (project_id, parent) = add_varied_rows(&store);
    assert_eq!(store.get_exchange(&project_id, &parent.id).unwrap().unwrap().resp_raw.len(), 300_000);
    drop(store);

    // A rebuild that fails part way leaves the earlier table, with enforcement back on.
    let file = TempProject::new();
    let before = {
        let store = file.open_in_earlier_layout();
        add_varied_rows(&store);
        store.lock().unwrap().execute("CREATE TABLE exchanges_wire_columns_last (in_the_way INTEGER)", []).unwrap();
        dump(&store)
    };
    let store = SqliteStore::open(file.path()).unwrap();
    assert!(!wire_columns_are_last(&store));
    assert!(dump(&store) == before);
    assert_eq!(number(&store, "PRAGMA foreign_keys"), 1);
    store.lock().unwrap().execute("DROP TABLE exchanges_wire_columns_last", []).unwrap();
    let before = dump(&store);
    drop(store);
    // With the obstacle gone, the next opening rebuilds it.
    let store = SqliteStore::open(file.path()).unwrap();
    assert!(wire_columns_are_last(&store));
    assert!(dump(&store) == before);
}
