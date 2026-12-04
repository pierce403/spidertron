//! Deterministic guards exercise the production ProjectStore methods. SQLite
//! VM work and column-access checks avoid machine-dependent CI timing gates.

use super::*;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::Connection;
use spidertron_core::sitemap::{SiteMapBuilder, SiteMapExchangeInput, SiteMapOptions};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

fn fixture(rows: i64) -> (SqliteStore, String) {
    let store = SqliteStore::open_in_memory().unwrap();
    let project = store.create_project("synthetic-performance", "", "fixture").unwrap();
    {
        let mut conn = store.lock().unwrap();
        let tx = conn.transaction().unwrap();
        let mut insert = tx.prepare(
            "INSERT INTO exchanges (id, project_id, sequence_num, scheme, host, port,
                method, path, req_len, resp_len, req_raw, resp_raw, created_at_ms)
             VALUES (?1, ?2, ?3, 'https', ?4, 443, 'GET', ?5, 4, 4, X'00FF0102', X'03FE0405', ?3)"
        ).unwrap();
        for seq in 1..=rows {
            let host = if seq % 2 == 0 { "target.local" } else { "noise.local" };
            insert.execute(params![
                format!("perf-{seq}"), project.id, seq, host, format!("/api/items/{}", seq % 128),
            ]).unwrap();
        }
        drop(insert);
        tx.commit().unwrap();
    }
    (store, project.id)
}

fn measured_vm_work<T>(store: &SqliteStore, run: impl FnOnce() -> T) -> (T, usize) {
    let steps = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&steps);
    store.lock().unwrap().progress_handler(1, Some(move || {
        observed.fetch_add(1, Ordering::Relaxed);
        false
    }));
    let result = run();
    store.lock().unwrap().progress_handler(0, None::<fn() -> bool>);
    (result, steps.load(Ordering::Relaxed))
}

fn assert_bounded_work(label: &str, first: usize, deep: usize) {
    assert!(first > 0, "SQLite progress instrumentation must be active");
    // Also reject a full scan on BOTH branches, which a depth ratio alone could
    // miss. This allows over three times the current work per returned row.
    assert!(first <= 64 * 128 + 1024,
        "{label} first page exceeded the 64-row VM-work budget: {first}");
    // A B-tree seek plus the same 64 returned rows should cost approximately
    // the same at any depth. Allow substantial planner/version overhead while
    // rejecting the former 20k-row rescan. This is an operation count, not time.
    assert!(deep <= first * 2 + 512,
        "{label} deep page scanned newer history: first={first}, deep={deep}");
    eprintln!("{label} SQLite VM steps: first={first}, deep={deep}");
}

#[test]
fn project_cursor_page_work_is_bounded_at_depth() {
    let (store, pid) = fixture(20_000);
    let (first, first_steps) = measured_vm_work(&store, || {
        store.list_project_exchange_summaries_page(&pid, None, 64).unwrap()
    });
    let (deep, deep_steps) = measured_vm_work(&store, || {
        store.list_project_exchange_summaries_page(&pid, Some(128), 64).unwrap()
    });
    assert_eq!(first.len(), 64);
    assert_eq!(deep.iter().map(|row| row.sequence_num).collect::<Vec<_>>(),
        (64..128).rev().collect::<Vec<_>>());
    assert_bounded_work("project", first_steps, deep_steps);
    for cursor in [None, Some(10_000)] {
        assert_eq!(store.list_project_exchange_summaries_page(&pid, cursor, 0).unwrap().len(), 1);
        assert_eq!(store.list_project_exchange_summaries_page(&pid, cursor, usize::MAX).unwrap().len(), 1000);
    }
    assert!(store.list_project_exchange_summaries_page(&pid, Some(i64::MIN), 64).unwrap().is_empty());
    assert!(store.list_project_exchange_summaries_page("missing-project", None, 64).unwrap().is_empty());
}

#[test]
fn origin_cursor_page_work_is_bounded_at_depth() {
    let (store, pid) = fixture(20_000);
    let (first, first_steps) = measured_vm_work(&store, || {
        store.list_origin_exchange_summaries_page(&pid, "https", "target.local", 443, None, 64).unwrap()
    });
    let (deep, deep_steps) = measured_vm_work(&store, || {
        store.list_origin_exchange_summaries_page(&pid, "https", "target.local", 443, Some(256), 64).unwrap()
    });
    assert_eq!(first.len(), 64);
    assert_eq!(deep.iter().map(|row| row.sequence_num).collect::<Vec<_>>(),
        (64..128).rev().map(|seq| seq * 2).collect::<Vec<_>>());
    assert!(deep.iter().all(|row| row.host == "target.local" && row.port == 443));
    assert_bounded_work("origin", first_steps, deep_steps);
    for cursor in [None, Some(10_000)] {
        assert_eq!(store.list_origin_exchange_summaries_page(&pid, "https", "target.local", 443, cursor, 0).unwrap().len(), 1);
        assert_eq!(store.list_origin_exchange_summaries_page(&pid, "https", "target.local", 443, cursor, usize::MAX).unwrap().len(), 1000);
    }
    assert!(store.list_origin_exchange_summaries_page(&pid, "http", "target.local", 443, None, 64).unwrap().is_empty());
    assert!(store.list_origin_exchange_summaries_page(&pid, "https", "target.local", 8443, None, 64).unwrap().is_empty());
}

#[test]
fn ordinary_history_uses_requested_first_page_and_seeks_exact_status() {
    let (store, pid) = fixture(20_000);
    store.lock().unwrap().execute("UPDATE exchanges SET status_code=418 WHERE project_id=?1 AND sequence_num IN (1,51)", [&pid]).unwrap();
    let filter = ExchangeFilter { limit: 1, ..Default::default() };
    let (_, direct_work) = measured_vm_work(&store, || store.list_project_exchange_summaries_page(&pid, None, 1).unwrap());
    let (first, lookup_work) = measured_vm_work(&store, || store.list_exchanges(&pid, &filter).unwrap());
    assert_eq!(first[0].sequence_num, 20_000);
    assert!(lookup_work <= direct_work * 2, "first result overfetched: {lookup_work} vs {direct_work}");
    for (code, offset, expected) in [(418, 0, Some(51)), (418, 1, Some(1)), (404, 0, None)] {
        let exact = ExchangeFilter { status_min: Some(code), status_max: Some(code), offset, ..filter.clone() };
        let (matches, work) = measured_vm_work(&store, || store.list_exchanges(&pid, &exact).unwrap());
        assert_eq!(matches.first().map(|row| row.sequence_num), expected);
        assert!(work <= 512, "exact status query scanned unrelated captures: {work} VM steps");
    }
    let older = store.list_status_summaries_page(&pid, 418, Some(51), 5).unwrap();
    assert_eq!(older.iter().map(|r| r.sequence_num).collect::<Vec<_>>(), [1]);
}

#[test]
fn summary_pages_never_read_wire_bodies() {
    let (store, pid) = fixture(8);
    store.lock().unwrap().authorizer(Some(|context: AuthContext<'_>| {
        match context.action {
            AuthAction::Read { table_name: "exchanges", column_name }
                if matches!(column_name, "req_raw" | "resp_raw" | "req_original_raw"
                    | "resp_original_raw" | "interim_resp_json" | "req_headers_json" | "resp_headers_json") => Authorization::Deny,
            _ => Authorization::Allow,
        }
    }));

    // Both first/deep branches must work while SQLite forbids body access.
    assert_eq!(store.list_exchange_summaries(&pid, 2).unwrap().len(), 2);
    for cursor in [None, Some(6)] {
        assert_eq!(store.list_project_exchange_summaries_page(&pid, cursor, 2).unwrap().len(), 2);
        assert_eq!(store.list_origin_exchange_summaries_page(&pid, "https", "target.local", 443, cursor, 2).unwrap().len(), 2);
    }
    let filter = ExchangeFilter { host_exact: Some("target.local".into()), offset: 1, limit: 2, ..Default::default() };
    let selected = store.list_exchanges(&pid, &filter).unwrap();
    assert_eq!(selected.iter().map(|r| r.sequence_num).collect::<Vec<_>>(), [6, 4]);
    let sorted = store.list_ordered_history_page(&pid, crate::HistoryOrder::new("path", true), 8, None, 2).unwrap();
    assert_eq!(sorted.iter().map(|r| r.sequence_num).collect::<Vec<_>>(), [1, 2]);
    // Negative control proves the guard is effective rather than a no-op.
    assert!(store.get_exchange(&pid, "perf-1").is_err());
    store.lock().unwrap().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
    let detail = store.get_exchange(&pid, "perf-1").unwrap().unwrap();
    assert_eq!(detail.req_raw, [0, 255, 1, 2]);
    assert_eq!(detail.resp_raw, [3, 254, 4, 5]);
}

/// The hosts and paths of `fixture`, with responses of `body` bytes, in whichever layout
/// `store` has.
fn body_fixture(store: SqliteStore, rows: i64, body: usize) -> (SqliteStore, String) {
    let project = store.create_project("synthetic-bodies", "", "fixture").unwrap();
    {
        let mut conn = store.lock().unwrap();
        let tx = conn.transaction().unwrap();
        let mut insert = tx.prepare(
            "INSERT INTO exchanges (id, project_id, sequence_num, scheme, host, port,
                method, path, req_len, resp_len, req_raw, resp_raw, created_at_ms)
             VALUES (?1, ?2, ?3, 'https', ?4, 443, 'GET', ?5, 4, ?6, X'00FF0102', zeroblob(?6), ?3)"
        ).unwrap();
        for seq in 1..=rows {
            let host = if seq % 2 == 0 { "target.local" } else { "noise.local" };
            insert.execute(params![format!("body-{seq}"), project.id, seq, host, format!("/api/items/{}", seq % 128), body as i64]).unwrap();
        }
        drop(insert);
        tx.commit().unwrap();
    }
    (store, project.id)
}

/// Database pages the connection asked its pager for while `run` executed. Walking a stored
/// value costs one page for each four kibibytes of it, whether or not the page was cached.
fn measured_pages<T>(store: &SqliteStore, run: impl FnOnce() -> T) -> (T, i64) {
    let fetched = || {
        let conn = store.lock().unwrap();
        [rusqlite::ffi::SQLITE_DBSTATUS_CACHE_HIT, rusqlite::ffi::SQLITE_DBSTATUS_CACHE_MISS].into_iter().map(|counter| {
            let (mut current, mut highest) = (0, 0);
            // SAFETY: the handle belongs to the locked connection and both outputs are valid.
            let status = unsafe { rusqlite::ffi::sqlite3_db_status(conn.handle(), counter, &mut current, &mut highest, 0) };
            assert_eq!(status, rusqlite::ffi::SQLITE_OK);
            i64::from(current)
        }).sum::<i64>()
    };
    let before = fetched();
    let result = run();
    (result, fetched() - before)
}

#[test]
fn listings_do_not_walk_message_bodies() {
    const BODY: usize = 128 * 1024;
    let listing = |store: SqliteStore| {
        let (store, pid) = body_fixture(store, 160, BODY);
        let (project, project_pages) = measured_pages(&store, || store.list_project_exchange_summaries_page(&pid, None, 64).unwrap());
        let (origin, origin_pages) = measured_pages(&store, || {
            store.list_origin_exchange_summaries_page(&pid, "https", "target.local", 443, Some(150), 64).unwrap()
        });
        assert_eq!((project.len(), origin.len()), (64, 64));
        assert_eq!(project[0].resp_len, BODY as i64);
        (project_pages, origin_pages)
    };
    let (project, origin) = listing(SqliteStore::open_in_memory().unwrap());
    let (earlier_project, earlier_origin) = listing(layout_tests::earlier_layout(Connection::open_in_memory().unwrap()));
    eprintln!("pages fetched for 64 rows: project {project} (earlier layout {earlier_project}), origin {origin} (earlier layout {earlier_origin})");
    // The earlier layout shows that the count sees body pages: 32 pages a row here.
    assert!(earlier_project > 64 * 30 && earlier_origin > 64 * 30, "{earlier_project} {earlier_origin}");
    // A row, its entry in the index and a share of the interior pages.
    assert!(project <= 64 * 6 && origin <= 64 * 6, "{project} {origin}");
}

fn build_fixture_site_map(store: &SqliteStore, pid: &str) -> usize {
    let options = SiteMapOptions::default();
    let mut builder = SiteMapBuilder::new(&[], &[], &options);
    let mut cursor = None;
    loop {
        let page = store.list_project_exchange_summaries_page(pid, cursor, 1000).unwrap();
        if page.is_empty() { break; }
        for row in page {
            cursor = Some(row.sequence_num);
            builder.record_exchange(&SiteMapExchangeInput {
                id: row.id,
                sequence_num: row.sequence_num,
                scheme: row.scheme,
                host: row.host,
                port: row.port,
                method: row.method,
                path: row.path,
                query: row.query,
                status_code: row.status_code,
                content_type: row.content_type,
                resp_len: row.resp_len,
                in_scope: row.in_scope,
                is_websocket: row.is_websocket,
                created_at_ms: row.created_at_ms,
            });
        }
    }
    let tree = builder.finish();
    assert_eq!(tree.total_hosts, 2);
    assert_eq!(tree.total_nodes, 134);
    tree.total_exchanges
}

fn report_profile(name: &str, rows: i64, page_size: usize, mut run: impl FnMut()) {
    const WARMUP: usize = 2;
    const SAMPLES: usize = 11;
    for _ in 0..WARMUP { run(); }
    let mut samples_us = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let started = Instant::now();
        run();
        samples_us.push(started.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let mut sorted = samples_us.clone();
    sorted.sort_by(f64::total_cmp);
    println!("SPIDERTRON_PERF {}", serde_json::json!({
        "schema_version": 1,
        "benchmark": name,
        "storage": "sqlite-memory",
        "cache": "warm",
        "fixture_rows": rows,
        "distinct_endpoints": 128,
        "page_size": page_size,
        "warmup": WARMUP,
        "samples_us": samples_us,
        "median_us": sorted[SAMPLES / 2],
        "p95_us": sorted[(SAMPLES * 95).div_ceil(100) - 1],
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "profile": "release",
    }));
}

#[test]
#[ignore = "diagnostic timings: run with --release --ignored --nocapture --test-threads=1"]
fn profile_summary_pages_and_site_map() {
    assert!(!cfg!(debug_assertions), "performance measurements require --release");
    for rows in [10_000, 100_000] {
        let (store, pid) = fixture(rows);
        for (label, cursor) in [("first", None), ("deep", Some(512))] {
            report_profile(&format!("project_page_{label}"), rows, 64, || {
                let page = store.list_project_exchange_summaries_page(&pid, cursor, 64).unwrap();
                assert_eq!(page.len(), 64);
                std::hint::black_box(page);
            });
            report_profile(&format!("origin_page_{label}"), rows, 64, || {
                let page = store.list_origin_exchange_summaries_page(&pid, "https", "target.local", 443, cursor, 64).unwrap();
                assert_eq!(page.len(), 64);
                std::hint::black_box(page);
            });
        }
        report_profile("full_site_map_from_summary_pages", rows, 1000, || {
            assert_eq!(build_fixture_site_map(&store, &pid), rows as usize);
        });
    }
}

#[test]
#[ignore = "diagnostic timings: run with --release --ignored --nocapture --test-threads=1"]
fn profile_listings_by_body_size() {
    assert!(!cfg!(debug_assertions), "performance measurements require --release");
    const ROWS: i64 = 512;
    let median = |samples: usize, run: &mut dyn FnMut()| {
        let mut elapsed_us: Vec<f64> = (0..samples).map(|_| {
            let started = Instant::now();
            run();
            started.elapsed().as_secs_f64() * 1e6
        }).collect();
        elapsed_us.sort_by(f64::total_cmp);
        elapsed_us[samples / 2]
    };
    for body in [16usize << 10, 256 << 10, 1 << 20] {
        let dir = std::env::temp_dir().join(format!("spidertron-listing-profile-{}-{body}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for layout in ["earlier", "current"] {
            let path = dir.join(format!("{layout}.db"));
            let conn = Connection::open(&path).unwrap();
            let store = if layout == "earlier" { layout_tests::earlier_layout(conn) } else { SqliteStore::init_conn(conn).unwrap() };
            let (store, pid) = body_fixture(store, ROWS, body);
            let page = |store: &SqliteStore| assert_eq!(store.list_project_exchange_summaries_page(&pid, None, 64).unwrap().len(), 64);
            let (_, pages) = measured_pages(&store, || page(&store));
            let page_us = median(11, &mut || page(&store));
            let site_map_us = median(5, &mut || assert_eq!(build_fixture_site_map(&store, &pid), ROWS as usize));
            println!("SPIDERTRON_PERF {}", serde_json::json!({
                "benchmark": "listings_by_body_size", "storage": "sqlite-file", "cache": "warm", "layout": layout,
                "fixture_rows": ROWS, "body_bytes": body, "file_bytes": std::fs::metadata(&path).unwrap().len(),
                "page_rows": 64, "page_pages_fetched": pages, "page_median_us": page_us, "site_map_median_us": site_map_us,
                "os": std::env::consts::OS, "arch": std::env::consts::ARCH, "profile": "release",
            }));
        }
        // What opening the earlier file costs once: time, and room for the write-ahead log.
        let path = dir.join("earlier.db");
        let file_bytes_before = std::fs::metadata(&path).unwrap().len();
        let (log, done) = (path.with_extension("db-wal"), std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)));
        let watcher = {
            let done = done.clone();
            std::thread::spawn(move || {
                let mut peak = 0;
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    peak = peak.max(std::fs::metadata(&log).map(|log| log.len()).unwrap_or(0));
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                peak
            })
        };
        let started = Instant::now();
        let store = SqliteStore::open(&path).unwrap();
        let rebuild_ms = started.elapsed().as_secs_f64() * 1e3;
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        let log_peak_bytes = watcher.join().unwrap();
        let pid: String = store.lock().unwrap().query_row("SELECT id FROM projects", [], |row| row.get(0)).unwrap();
        let (_, pages) = measured_pages(&store, || store.list_project_exchange_summaries_page(&pid, None, 64).unwrap());
        println!("SPIDERTRON_PERF {}", serde_json::json!({
            "benchmark": "rebuild_earlier_layout", "fixture_rows": ROWS, "body_bytes": body, "rebuild_ms": rebuild_ms,
            "file_bytes_before": file_bytes_before, "file_bytes_after": std::fs::metadata(&path).unwrap().len(),
            "log_peak_bytes": log_peak_bytes, "page_pages_fetched_after": pages,
        }));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
