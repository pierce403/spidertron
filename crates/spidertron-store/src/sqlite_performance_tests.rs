//! Deterministic guards exercise the production ProjectStore methods. SQLite
//! VM work and column-access checks avoid machine-dependent CI timing gates.

use super::*;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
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
