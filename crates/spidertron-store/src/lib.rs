mod history;
pub use history::{HistoryOrder, HistorySearch, HistoryText};
pub mod migrate;
mod migrate_reports;
pub use migrate_reports::quickscan_jobs_key;
pub mod models;
pub mod postgres;
pub mod schema;
pub mod sqlite;
pub mod traits;

pub use migrate::{migrate_store, MigrationReport};
pub use models::*;
pub use postgres::PostgresStore;
pub use schema::{SqlDialect, StorageConfig};
pub use sqlite::SqliteStore;
pub use traits::{ProjectStore, StoreError, StoreResult};

use std::sync::Arc;

pub(crate) fn report_created_at(json: &str) -> i64 {
    #[derive(serde::Deserialize)]
    struct Timestamp {
        created_at_ms: i64,
    }
    serde_json::from_str::<Timestamp>(json).map_or(0, |report| report.created_at_ms)
}

/// Open either a local SQLite database or a PostgreSQL database behind the unified `ProjectStore` trait.
pub fn open_store(config: &StorageConfig) -> StoreResult<Arc<dyn ProjectStore>> {
    match config {
        StorageConfig::Sqlite { path } => Ok(Arc::new(SqliteStore::open(path)?)),
        StorageConfig::Postgres { database_url } => Ok(Arc::new(PostgresStore::connect(database_url)?)),
    }
}

#[cfg(test)]
pub(crate) mod compliance_tests {
    use super::*;
    use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, ActorKind, AttributionBasis, TrafficSource};
    use spidertron_core::scope::{ScopeRule, ScopeRuleType};

    pub(crate) fn run_store_compliance(store: &dyn ProjectStore) {
        let p1 = store.create_project(&format!("p1-{}", new_id()), "desc", "dean").unwrap();
        let p2 = store.create_project(&format!("p2-{}", new_id()), "desc", "dean").unwrap();

        let task = store
            .create_task(&TaskRecord {
                id: new_id(),
                project_id: p1.id.clone(),
                title: "Verify auth".into(),
                description: "Check tokens".into(),
                status: "open".into(),
                assignee: "fabian".into(),
                external_ref: "GH-7".into(),
                created_by: "dean".into(),
                created_at_ms: now_ms(),
                updated_at_ms: now_ms(),
            })
            .unwrap();
        // An update reads the task and then writes it; on PostgreSQL this once took the
        // client lock twice and never returned.
        let updated = store.update_task(&p1.id, &task.id, Some("in_progress"), None, None, Some("Checking"), None).unwrap();
        assert_eq!((updated.status.as_str(), updated.description.as_str(), updated.title.as_str()), ("in_progress", "Checking", "Verify auth"));
        assert_eq!(store.get_task(&p1.id, &task.id).unwrap().unwrap().status, "in_progress");
        assert!(store.update_task(&p2.id, &task.id, Some("done"), None, None, None, None).is_err());

        let req_raw = b"POST /v1/login HTTP/1.1\r\nHost: demo.local\r\nx-Raw: 1\r\nContent-Length: 4\r\n\r\n\x00\xffab".to_vec();
        let resp_raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();

        let ex = store
            .insert_exchange(&NewExchange {
                id: new_id(),
                project_id: p1.id.clone(),
                scheme: "https".into(),
                host: "demo.local".into(),
                port: 443,
                method: "POST".into(),
                path: "/v1/login".into(),
                query: String::new(),
                http_version: "HTTP/1.1".into(),
                status_code: Some(200),
                content_type: "text/plain".into(),
                duration_ms: 5,
                req_raw: req_raw.clone(),
                resp_raw: resp_raw.clone(),
                req_original_raw: b"POST http://demo.local/v1/login HTTP/1.1\r\nHost: demo.local\r\n\r\n\x00\xffab".to_vec(),
                resp_original_raw: Vec::new(),
                interim_responses_raw: vec![b"HTTP/1.1 100 Continue\r\n\r\n".to_vec()],
                req_headers: vec![],
                resp_headers: vec![],
                source: TrafficSource::Proxy,
                attribution: ActorAttribution::new("fabian", ActorKind::Agent, Some(task.id.clone()))
                    .with_basis(AttributionBasis::AgentToken),
                parent_exchange_id: None,
                in_scope: true,
                intercepted: false,
                modified: false,
                is_websocket: false,
                tags: vec!["auth".into()],
                notes: "binary body check".into(),
                error_text: String::new(),
                attempt_state: "completed".into(),
                failure_stage: String::new(),
                transforms: vec!["proxy.absolute_uri_to_origin_form".into()],
                truncated: false,
                created_at_ms: now_ms(),
            })
            .unwrap();

        let job_id = new_id();
        for _ in 0..2 {
            store.index_crawl_capture(&p1.id, &job_id, 2, ex.sequence_num).unwrap();
        }
        let pages = store.list_crawl_captures(&p1.id, &job_id, 2, 0, 5).unwrap();
        assert_eq!(pages.len(), 1);
        assert_eq!((&pages[0].exchange_id, pages[0].sequence_num, pages[0].status_code), (&ex.id, ex.sequence_num, ex.status_code));
        assert_eq!((&pages[0].path, &pages[0].query, pages[0].port), (&ex.path, &ex.query, ex.port));
        assert!(store.list_crawl_captures(&p1.id, &job_id, 2, ex.sequence_num, 5).unwrap().is_empty());
        assert!(store.list_crawl_captures(&p2.id, &job_id, 2, 0, 5).unwrap().is_empty());
        assert!(store.list_crawl_captures(&p1.id, &job_id, 0, 0, 5).unwrap().is_empty());
        assert!(store.list_crawl_captures(&p1.id, "other-job", 2, 0, 5).unwrap().is_empty());
        assert!(store.index_crawl_capture(&p2.id, &job_id, 2, ex.sequence_num).is_err());

        let detail = store.get_exchange(&p1.id, &ex.id).unwrap().unwrap();
        assert_eq!(detail.req_raw, req_raw);
        assert_eq!(detail.resp_raw, resp_raw);
        assert_eq!(detail.summary.actor_name, "fabian");
        assert_eq!(detail.summary.task_id.as_deref(), Some(task.id.as_str()));
        // The attribution basis is stored with the row and read back by the insert, the
        // detail, every listing shape and the basis filter.
        assert_eq!(ex.attribution_basis, AttributionBasis::AgentToken);
        assert_eq!(detail.summary.attribution_basis, AttributionBasis::AgentToken);
        for listed in [
            store.list_exchanges(&p1.id, &ExchangeFilter::default()).unwrap(),
            store.list_exchange_summaries(&p1.id, 5).unwrap(),
            store.list_ordered_history_page(&p1.id, HistoryOrder::new("host", true), ex.sequence_num, None, 5).unwrap(),
            store.list_project_exchange_summaries_page(&p1.id, None, 5).unwrap(),
            store.list_origin_exchange_summaries_page(&p1.id, "https", "demo.local", 443, None, 5).unwrap(),
        ] {
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].attribution_basis, AttributionBasis::AgentToken);
        }
        let by_basis = |basis: &str| store.list_exchanges(&p1.id, &ExchangeFilter {
            attribution_basis: Some(basis.into()), ..Default::default()
        }).unwrap().len();
        assert_eq!((by_basis("agent_token"), by_basis("proxy_claim")), (1, 0));
        assert!(store.list_exchanges(&p2.id, &ExchangeFilter::default()).unwrap().is_empty());

        // Exercise both cursor SQL shapes on every configured backend. Cursor
        // bounds are exclusive and the origin key includes scheme and port.
        for cursor in [None, Some(ex.sequence_num + 1)] {
            let project_page = store.list_project_exchange_summaries_page(&p1.id, cursor, 1).unwrap();
            assert_eq!(project_page.len(), 1);
            assert_eq!(project_page[0].id, ex.id);
            let origin_page = store.list_origin_exchange_summaries_page(
                &p1.id, "https", "demo.local", 443, cursor, 1,
            ).unwrap();
            assert_eq!(origin_page.len(), 1);
            assert_eq!(origin_page[0].id, ex.id);
        }
        assert!(store.list_project_exchange_summaries_page(&p1.id, Some(ex.sequence_num), 1).unwrap().is_empty());
        assert!(store.list_origin_exchange_summaries_page(&p1.id, "https", "demo.local", 443, Some(ex.sequence_num), 1).unwrap().is_empty());
        assert!(store.list_origin_exchange_summaries_page(&p1.id, "https", "demo.local", 8443, None, 1).unwrap().is_empty());
        assert!(store.list_project_exchange_summaries_page(&p2.id, None, 1).unwrap().is_empty());

        let cursor = ex.sequence_num;
        assert_eq!(store.migration_exchange_ids(&p1.id, 0, cursor).unwrap(), vec![(cursor, ex.id.clone())]);
        assert!(store.migration_exchange_ids(&p1.id, cursor, cursor + 1).unwrap().is_empty());
        assert!(store.migration_exchange_ids(&p1.id, 0, cursor - 1).unwrap().is_empty());
        assert!(store.migration_exchange_ids(&p2.id, 0, cursor).unwrap().is_empty());

        // A concurrent metadata write or an invalid index row must leave the previous report intact.
        let key = quickscan_jobs_key(&p2.id);
        let original = r#"[{"id":"existing"}]"#;
        store.set_meta(&key, original).unwrap();
        assert!(store.save_migrated_crawl_reports(&p2.id, None, "[]", &[]).is_err());
        assert!(store.save_migrated_crawl_reports(&p2.id, Some("stale"), "[]", &[]).is_err());
        let snapshot = ("atomic-test".into(), "completed".into(), "{}".into());
        assert!(store.save_migrated_crawl_report_rows(&p2.id, Some(original), "[]", &[snapshot], &[("missing".into(), 0, 999)]).is_err());
        assert!(store.crawl_report(&p2.id, "atomic-test").unwrap().is_none());
        assert_eq!(store.get_meta(&key).unwrap().as_deref(), Some(original));
        // This project is also used as a migration source below.
        store.set_meta(&key, "[]").unwrap();

        let finding = store.insert_finding(&FindingRecord {
            id: new_id(), project_id: p1.id.clone(), exchange_id: Some(ex.id.clone()),
            rule_id: "fixture.branch".into(), title: "Branch finding".into(),
            severity: "low".into(), category: "fixture".into(), confidence: "high".into(),
            description: String::new(), evidence: String::new(), remediation: String::new(),
            status: "open".into(), actor_name: "fabian".into(),
            actor_kind: ActorKind::Agent, task_id: None, created_at_ms: now_ms(),
        }).unwrap();
        let branch = store.list_site_map_findings_page(&p1.id, "https", "DEMO.LOCAL", 443, "/v1", None, 100).unwrap();
        assert_eq!(branch.len(), 1);
        assert_eq!(branch[0].id, finding.id);
        assert!(store.list_site_map_findings_page(&p1.id, "https", "demo.local", 443, "/v10", None, 100).unwrap().is_empty());
        assert!(store.list_site_map_findings_page(&p1.id, "https", "other.local", 443, "/v1", None, 100).unwrap().is_empty());
        assert!(store.list_site_map_findings_page(&p1.id, "https", "demo.local", 443, "/v1", Some((finding.created_at_ms, &finding.id)), 100).unwrap().is_empty());

        store
            .upsert_scope_rule(
                &ScopeRule {
                    id: new_id(),
                    project_id: p1.id.clone(),
                    rule_type: ScopeRuleType::Include,
                    scheme: Some("https".into()),
                    host_pattern: "*.demo.local".into(),
                    port: None,
                    path_pattern: None,
                    is_regex: false,
                    enabled: true,
                    priority: 0,
                },
                "fabian",
            )
            .unwrap();
        assert_eq!(store.list_scope_rules(&p1.id).unwrap().len(), 1);
    }

    #[test]
    fn sqlite_compliance_and_lossless_migration_roundtrip() {
        let src = SqliteStore::open_in_memory().unwrap();
        src.set_meta("node_ed25519_secret_hex", "deadbeef").unwrap();
        run_store_compliance(&src);

        let dst = SqliteStore::open_in_memory().unwrap();
        let report = migrate_store(&src, &dst).unwrap();
        assert_eq!(report.projects, 2);
        assert_eq!(report.tasks, 1);
        assert_eq!(report.exchanges, 1);
        assert_eq!(report.scope_rules, 1);
        assert_eq!(
            dst.get_meta("node_ed25519_secret_hex").unwrap().as_deref(),
            Some("deadbeef")
        );

        let dst_projects = dst.list_projects().unwrap();
        let p1 = dst_projects.iter().find(|p| p.name.starts_with("p1-")).unwrap();
        let list = dst.list_exchanges(&p1.id, &ExchangeFilter::default()).unwrap();
        assert_eq!(list.len(), 1);
        let detail = dst.get_exchange(&p1.id, &list[0].id).unwrap().unwrap();
        assert!(detail.req_raw.ends_with(b"\x00\xffab"));
        assert_eq!(detail.summary.actor_name, "fabian");
        // Migration copies the attribution basis with the row.
        assert_eq!(detail.summary.attribution_basis, AttributionBasis::AgentToken);
    }

    #[test]
    fn migration_pages_all_exchanges_past_old_five_thousand_limit() {
        const TOTAL: usize = 5_001;
        let src = SqliteStore::open_in_memory().unwrap();
        let dst: Box<dyn ProjectStore> = match std::env::var("SPIDERTRON_TEST_PG_URL") {
            Ok(url) => Box::new(PostgresStore::connect(&url).unwrap()),
            Err(_) => Box::new(SqliteStore::open_in_memory().unwrap()),
        };
        let run_id = new_id();
        let project = src
            .create_project(&format!("large-migration-{run_id}"), "", "synthetic")
            .unwrap();
        for index in 0..TOTAL {
            let id = format!("{run_id}-migration-{index:05}");
            let parent_exchange_id =
                (index > 0).then(|| format!("{run_id}-migration-{:05}", index - 1));
            src.insert_exchange(&NewExchange {
                id,
                project_id: project.id.clone(),
                scheme: "http".into(),
                host: "synthetic.invalid".into(),
                port: 80,
                method: "GET".into(),
                path: format!("/item/{index:05}"),
                query: String::new(),
                http_version: "HTTP/1.1".into(),
                status_code: Some(200),
                content_type: "text/plain".into(),
                duration_ms: 1,
                req_raw: format!("GET /item/{index:05} HTTP/1.1\r\nHost: synthetic.invalid\r\n\r\n")
                    .into_bytes(),
                resp_raw: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n\x00\xff".to_vec(),
                req_original_raw: Vec::new(),
                resp_original_raw: Vec::new(),
                interim_responses_raw: Vec::new(),
                req_headers: Vec::new(),
                resp_headers: Vec::new(),
                source: TrafficSource::Proxy,
                attribution: ActorAttribution::new("synthetic", ActorKind::Engine, None),
                parent_exchange_id,
                in_scope: true,
                intercepted: false,
                modified: false,
                is_websocket: false,
                tags: Vec::new(),
                notes: String::new(),
                error_text: String::new(),
                attempt_state: "completed".into(),
                failure_stage: String::new(),
                transforms: Vec::new(),
                truncated: false,
                created_at_ms: index as i64,
            })
            .unwrap();
        }

        // Cross an index page boundary. The report also contains a stale sample and
        // a legacy sibling without depth fields, both found in previously saved projects.
        let job = new_id();
        for sequence in 1..=257 {
            src.index_crawl_capture(&project.id, &job, 1, sequence).unwrap();
        }
        let first_id = format!("{run_id}-migration-00000");
        let reports = serde_json::json!([
            {"id": job, "project_id": project.id, "indexed_pages_by_depth": [0,257],
             "future_field": {"version": 7}, "page_samples_by_depth": [[],[
                 {"exchange_id":first_id,"sequence_num":888}, {"exchange_id":"deleted","sequence_num":1}]]},
            {"id":new_id(), "project_id":project.id}
        ]);
        src.set_meta(&quickscan_jobs_key(&project.id), &reports.to_string()).unwrap();

        let report = migrate_store(&src, dst.as_ref()).unwrap();
        assert_eq!(report.exchanges, TOTAL);
        let copied = dst.get_project_by_name(&project.name).unwrap().unwrap();
        assert_eq!((report.quickscan_reports, report.crawl_depth_captures), (2, 257));
        let value = dst.get_meta(&quickscan_jobs_key(&copied.id)).unwrap().unwrap();
        let saved: serde_json::Value = serde_json::from_str(&value).unwrap();
        assert_eq!(saved[0]["project_id"], copied.id);
        assert_eq!(saved[0]["future_field"], reports[0]["future_field"]);
        assert_eq!(saved[0]["page_samples_by_depth"][1], serde_json::json!([{"exchange_id":first_id,"sequence_num":1}]));
        assert!(saved[1].get("page_samples_by_depth").is_none());
        assert!(saved[1].get("indexed_pages_by_depth").is_none());
        let last_index = dst.list_crawl_captures(&copied.id, &job, 1, 256, 10).unwrap();
        assert_eq!(last_index.len(), 1);
        assert_eq!(last_index[0].sequence_num, 257);
        let mut before = None;
        let mut count = 0;
        loop {
            let page = dst
                .list_project_exchange_summaries_page(&copied.id, before, 1_000)
                .unwrap();
            if page.is_empty() {
                break;
            }
            assert!(page
                .windows(2)
                .all(|pair| pair[0].sequence_num > pair[1].sequence_num));
            before = page.last().map(|item| item.sequence_num);
            count += page.len();
        }
        assert_eq!(count, TOTAL);
        for index in [0, 999, 1000, 4999] {
            let id = format!("{run_id}-migration-{index:05}");
            let saved = dst.get_exchange(&copied.id, &id).unwrap().unwrap();
            assert_eq!(saved.summary.path, format!("/item/{index:05}"));
            let parent = (index > 0).then(|| format!("{run_id}-migration-{:05}", index - 1));
            assert_eq!(saved.summary.parent_exchange_id, parent);
        }
        let last = dst
            .get_exchange(&copied.id, &format!("{run_id}-migration-05000"))
            .unwrap()
            .unwrap();
        assert_eq!(
            last.summary.parent_exchange_id.as_deref(),
            Some(format!("{run_id}-migration-04999").as_str())
        );
        assert!(last.resp_raw.ends_with(b"\x00\xff"));
        assert_eq!(last.summary.actor_name, "synthetic");
    }

    #[test]
    fn migration_rejects_conflicting_job_ids_and_foreign_source_reports() {
        let src = SqliteStore::open_in_memory().unwrap();
        let dst = SqliteStore::open_in_memory().unwrap();
        let from = src.create_project("from", "", "fixture").unwrap();
        let other = dst.create_project("other", "", "fixture").unwrap();
        let existing = serde_json::json!([{"id":"job", "project_id":other.id}]).to_string();
        dst.set_meta(&quickscan_jobs_key(&other.id), &existing).unwrap();
        for (id, owner) in [("job", from.id.as_str()), ("another", "wrong-project")] {
            let input = serde_json::json!([{"id":id, "project_id":owner}]).to_string();
            src.set_meta(&quickscan_jobs_key(&from.id), &input).unwrap();
            assert!(migrate_store(&src, &dst).is_err());
            let to = dst.get_project_by_name("from").unwrap().unwrap();
            assert!(dst.get_meta(&quickscan_jobs_key(&to.id)).unwrap().is_none());
            assert_eq!(dst.get_meta(&quickscan_jobs_key(&other.id)).unwrap().as_deref(), Some(existing.as_str()));
        }
    }

    /// Runs full `PostgresStore` compliance + SQLite-to-PostgreSQL migration test
    /// whenever `SPIDERTRON_TEST_PG_URL` is provided in the environment.
    #[test]
    fn postgres_compliance_when_url_configured() {
        let Ok(url) = std::env::var("SPIDERTRON_TEST_PG_URL") else {
            return;
        };
        let pg = PostgresStore::connect(&url).expect("connect to SPIDERTRON_TEST_PG_URL");
        assert_eq!(pg.backend_name(), "postgres");
        run_store_compliance(&pg);
    }

    /// A plain completed proxy exchange in `project_id`.
    fn compliance_exchange(project_id: &str) -> NewExchange {
        NewExchange {
            id: new_id(),
            project_id: project_id.into(),
            scheme: "http".into(),
            host: "fixture.invalid".into(),
            port: 80,
            method: "GET".into(),
            path: "/after".into(),
            query: String::new(),
            http_version: "HTTP/1.1".into(),
            status_code: Some(200),
            content_type: "text/plain".into(),
            duration_ms: 1,
            req_raw: b"GET /after HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n".to_vec(),
            resp_raw: b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            req_original_raw: Vec::new(),
            resp_original_raw: Vec::new(),
            interim_responses_raw: Vec::new(),
            req_headers: vec![],
            resp_headers: vec![],
            source: TrafficSource::Proxy,
            attribution: ActorAttribution::default(),
            parent_exchange_id: None,
            in_scope: true,
            intercepted: false,
            modified: false,
            is_websocket: false,
            tags: vec![],
            notes: String::new(),
            error_text: String::new(),
            attempt_state: "completed".into(),
            failure_stage: String::new(),
            transforms: vec![],
            truncated: false,
            created_at_ms: now_ms(),
        }
    }

    /// A PostgreSQL database from before the attribution basis gains the column on connect:
    /// old rows read back as `unknown`, new rows store their basis. It runs in its own
    /// throwaway database, because dropping a column in the shared one would break the
    /// compliance tests running beside it.
    #[test]
    fn postgres_database_from_before_the_attribution_basis_upgrades_when_url_configured() {
        let Ok(url) = std::env::var("SPIDERTRON_TEST_PG_URL") else {
            return;
        };
        let name = format!("spidertron_basis_{}", new_id().replace('-', ""));
        let admin = |sql: &str| {
            let mut client = ::postgres::Client::connect(&url, ::postgres::NoTls).unwrap();
            client.batch_execute(sql).unwrap();
        };
        admin(&format!("CREATE DATABASE {name}"));
        let (base, params) = match url.split_once('?') {
            Some((b, p)) => (b, format!("?{p}")),
            None => (url.as_str(), String::new()),
        };
        let authority = base.find("://").map(|i| i + 3).unwrap_or(0);
        let path = base[authority..].find('/').map(|i| authority + i).unwrap_or(base.len());
        let scoped = format!("{}/{name}{params}", &base[..path]);

        let project_id = {
            let store = PostgresStore::connect(&scoped).unwrap();
            let project = store.create_project("legacy", "", "operator").unwrap();
            drop(store);
            let mut client = ::postgres::Client::connect(&scoped, ::postgres::NoTls).unwrap();
            client.batch_execute("ALTER TABLE exchanges DROP COLUMN attribution_basis").unwrap();
            client.execute(
                "INSERT INTO exchanges (id, project_id, sequence_num, scheme, host, port, method, path, status_code,
                    req_len, resp_len, source, actor_name, actor_kind, req_raw, resp_raw, created_at_ms)
                 VALUES ('legacy-1', $1, 1, 'http', 'fixture.invalid', 80, 'GET', '/legacy', 200, 4, 0, 'proxy',
                    'browser', 'browser', '\\x00ff0102'::bytea, ''::bytea, 1)",
                &[&project.id],
            ).unwrap();
            project.id
        };
        let store = PostgresStore::connect(&scoped).unwrap();
        let old = store.get_exchange(&project_id, "legacy-1").unwrap().unwrap();
        assert_eq!((old.summary.actor_name.as_str(), old.summary.attribution_basis), ("browser", AttributionBasis::Unknown));
        assert_eq!(old.req_raw, b"\x00\xff\x01\x02");
        let new = store.insert_exchange(&NewExchange {
            attribution: ActorAttribution::proxy_default(None),
            ..compliance_exchange(&project_id)
        }).unwrap();
        assert_eq!(new.attribution_basis, AttributionBasis::Unauthenticated);
        let listed = store.list_exchanges(&project_id, &ExchangeFilter::default()).unwrap();
        let bases: Vec<_> = listed.iter().map(|e| (e.id.clone(), e.attribution_basis)).collect();
        assert!(bases.contains(&("legacy-1".to_string(), AttributionBasis::Unknown)), "{bases:?}");
        assert!(bases.contains(&(new.id.clone(), AttributionBasis::Unauthenticated)), "{bases:?}");
        drop(store);
        admin(&format!("DROP DATABASE {name} WITH (FORCE)"));
    }

    /// The synchronous PostgreSQL client must also work when the node calls
    /// ProjectStore from a Tokio current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn postgres_compliance_inside_async_runtime_when_url_configured() {
        let Ok(url) = std::env::var("SPIDERTRON_TEST_PG_URL") else {
            return;
        };
        let pg = PostgresStore::connect(&url).expect("connect from async runtime");
        run_store_compliance(&pg);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sqlite_to_live_postgres_migration_inside_async_runtime_when_url_configured() {
        let Ok(url) = std::env::var("SPIDERTRON_TEST_PG_URL") else {
            return;
        };
        let src = SqliteStore::open_in_memory().unwrap();
        src.set_meta("node_ed25519_secret_hex", "synthetic-test-key").unwrap();
        run_store_compliance(&src);

        let pg = PostgresStore::connect(&url).expect("connect from async runtime");
        let report = migrate_store(&src, &pg).unwrap();
        assert_eq!(report.projects, 2);
        assert_eq!(report.tasks, 1);
        assert_eq!(report.exchanges, 1);
        assert_eq!(report.findings, 1);
        assert_eq!(report.scope_rules, 1);
        assert_eq!(pg.get_meta("node_ed25519_secret_hex").unwrap().as_deref(), Some("synthetic-test-key"));

        let p1_name = src.list_projects().unwrap().into_iter().find(|p| p.name.starts_with("p1-")).unwrap().name;
        let p1 = pg.get_project_by_name(&p1_name).unwrap().unwrap();
        let exchanges = pg.list_exchanges(&p1.id, &ExchangeFilter::default()).unwrap();
        assert_eq!(exchanges.len(), 1);
        let detail = pg.get_exchange(&p1.id, &exchanges[0].id).unwrap().unwrap();
        assert!(detail.req_raw.ends_with(b"\x00\xffab"));
        assert_eq!(detail.summary.actor_name, "fabian");
        // Migration copies the attribution basis with the row.
        assert_eq!(detail.summary.attribution_basis, AttributionBasis::AgentToken);
        assert_eq!(pg.list_findings(&p1.id).unwrap().len(), 1);
    }
}
