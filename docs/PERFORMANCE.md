# Performance investigation and optimization plan

Reviewed 2026-12-01 against `1b5b0a1` (v0.1.51). The behavioral requirements
are [PERF-01–06 in FEATURES.md](../FEATURES.md#perf-01). This is a source
audit and reproducible test plan, not a profile of an operator's session.

## Findings and implementation order

The desktop embeds a multithreaded Tokio node and communicates through the same
localhost HTTP/WebSocket API as the browser UI. Profile that boundary before
considering a framework change. A slow database call, expensive response
conversion, and slow WebView rendering need different remedies.

| Order | Source evidence | Work to measure and remove | Acceptance condition |
| --- | --- | --- | --- |
| 1 | `App.vue` filtered History and `SiteMapView.vue` live refresh watchers restarted trailing debounce timers for every event. | Continuous traffic could defer refresh indefinitely; slow refreshes could overlap. Use fixed-window coalescing with one active refresh, one pending refresh, and stale-result invalidation. | Fake-clock tests prove progress during sustained events, bounded request count, recovery, and disposal. New project/filter/selection responses win. |
| 1 | `sqlite.rs` and `postgres.rs` summary cursor queries used an optional-cursor `OR`. | SQLite could scan all newer index entries on each deep page. Use separate first-page and direct range-predicate query shapes. | Public store calls return the same exclusive cursor pages while database work stays proportional to page size; raw-body columns are never read. |
| 2 | Both stores' `list_exchanges` select `req_raw` and `resp_raw`, even for ordinary History. PostgreSQL uses `Client.query` without a SQL limit and materializes all project rows before Rust filtering/capping. | Unnecessary body reads, allocations, broad scans, and mutex hold time; HTTPQL body queries also hydrate individual details. | Push supported metadata predicates/order/limits into SQL; split summary reads from bounded body searches; test rare matches, deep pages, binary content, and honest completeness across both backends. |
| 2 | `api.rs::compute_site_map` loads all findings and pages through all summaries on every request. | Full aggregation, serialization, and JSON parsing repeat even when one exchange changed. | Revision-keyed incremental/cache updates and lazy subtree delivery preserve complete counts, scope/finding invalidation, old endpoints, and project isolation. |
| 3 | `ProjectStore` is synchronous; SQLite/PostgreSQL share a mutex-protected connection/client. API handlers call stores, HTTPQL, Site Map, and inspector code directly. Proxy/Replay wrap synchronous passive scans in `tokio::spawn(async { ... })`. | DB lock waits and CPU work can occupy executor workers and delay otherwise unrelated requests. | A bounded database/CPU worker boundary keeps status, events, proxy traffic, and cancellation responsive during expensive work. Queue depth, lock wait, and execution time are measured separately. |
| 3 | `quickscan.rs::update_job` clones a growing job; `persist_project_jobs` clones/sorts retained jobs, serializes up to 50 full snapshots, writes metadata, and emits a full update. | Growing audit/browser ledgers amplify persistence, event payloads, and UI work on every progress update. | Compact progress updates and bounded checkpoints retain complete evidence, immediate terminal/cancel persistence, and restart correctness; bytes written/sent per update are measured independently of ledger length. |
| 4 | `ExchangeDetail::from_parts` builds text/base64 copies; Comparer tokenizes complete inputs before applying `MAX_DIFF_UNITS`, with one allocation per byte in byte mode. | Inspect/Compare can consume large CPU and memory before their visible output is bounded. | Separate internal raw data from presentation; bounded previews and token production before allocation; allocation/work tests preserve complete original bytes, whole-input hashes, lengths, and truthful truncation. |
| 4 | Site Map materializes every expanded row; History renders its whole loaded list; snapshots use deep reactivity and detail/hex work can repeat during updates. | Large DOM trees, reactive traversal, rerenders, and stale inspector requests. | Virtualize rows, consider immutable shallow snapshots, memoize detail views, and cancel/discard obsolete requests. Verify DOM count, selection/keyboard behavior, long tasks, and heap recovery. |
| 5 | Scope/rewrite matching and passive checks compile regexes repeatedly; transport builds TLS configuration and Replay opens new connections. | Repeated setup may matter after larger sources of repeated work are removed. | Profile first, then cache only demonstrated hot work with explicit rule/TLS revisions and bounded eviction. Connection reuse must preserve raw framing, identity, routing, and deliberate race-test semantics. |

The first two rows have targeted fixes and regression guards in this contribution.
The Quickscan progress row has a first slice:
[progress checkpoints](#quickscan-progress-checkpoints) bound how often a running
job is saved and broadcast, while each snapshot still carries the whole check ledger.
The other rows are planned work, and a [second audit](#source-audit-of-2026-12-04)
continues the list from row 6. The SQLite work counters establish a database
execution improvement; they do not establish an end-to-end desktop speedup or a
PostgreSQL performance result.

### Initial measurements

The previous nullable-cursor query was temporarily restored as a negative
control. Both new deep-page tests failed, then passed again with the direct
range predicates. For a 64-row page in a 20,000-exchange SQLite fixture:

| Query | First page VM steps | Deep page, previous query | Deep page, direct range |
| --- | ---: | ---: | ---: |
| Project summaries | 2,384 | 121,826 | 2,398 |
| Exact-origin summaries | 2,429 | 61,875 | 2,453 |

An optimized-build sample on a shared AMD EPYC 9V74 Linux x86_64 runner with
Rust 1.91.1 produced these medians (two warmups and eleven samples):

| Operation | 10,000 exchanges | 100,000 exchanges |
| --- | ---: | ---: |
| Deep project page, 64 rows | 130.9 microseconds | 147.4 microseconds |
| Deep exact-origin page, 64 rows | 133.8 microseconds | 137.3 microseconds |
| Full Site Map from summary pages | 22.60 ms | 243.51 ms |

[Raw sample data](performance-summary-sample.json) includes every timing sample
and environment/fixture limitations. This is warm in-memory SQLite with tiny
synthetic bodies and 128 distinct endpoints. The 100k full-tree p95 was 468.98 ms;
with eleven observations, nearest-rank p95 is the maximum and remains noisy.
The sample supports prioritizing repeated full-tree builds, but it is not a
portable latency budget or an API/native UI benchmark.

The changed SQL also passed the shared compliance fixture against a temporary
live PostgreSQL 17.12 server with `SPIDERTRON_TEST_PG_URL` set, covering both
cursor branches, exclusive boundaries, and project/origin isolation. This is
functional coverage, not a PostgreSQL scale or query-plan measurement.

### Source audit of 2026-12-04

A second reading of the source at `2ee35ca`, after the first two rows above, the
progress checkpoints and the wordlist index. Each row was confirmed in the named
function. Row 6 is measured and done. The others are candidates, in the order they
will be measured, and a row is dropped if its measurement shows no cost worth
removing.

| Order | Source evidence | Work to measure and remove | Acceptance condition | State |
| --- | --- | --- | --- | --- |
| 6 | `schema.rs` declares the seven message columns of `exchanges` before `source`, the actor, flag, tag, note and timestamp columns that every summary query selects. | SQLite stores a row's columns in declaration order and follows a large value's overflow pages to reach the columns after it. A History or Site Map listing therefore reads one page per four kibibytes of every listed message, although it selects no message. | Listing work is independent of message size on new and existing project files. Rows, row identifiers, references and indexes are unchanged. A page-count guard fails if a listing column is declared after a message column. | Done: [listings and message bodies](#listings-and-message-bodies) |
| 7 | `quickscan.rs::enqueue_candidates_with_variant_limit` finds the insertion point of each candidate by scanning the queue from the front, lowercasing every queued path twice, then inserts into the middle of the `VecDeque`. | Work per discovered URL grows with the length of the queue. One sitemap can add 5,000 locations. | Enqueueing costs the same for a short and a long queue. Fetch order is unchanged: discovery documents, then pages, then terminal probes, each in arrival order, with depth promotion as before. | Not measured |
| 8 | `sqlite.rs::finding_exists` counts every matching row, and no index covers `(project_id, exchange_id, rule_id)`: the lookup reads the project's findings. `scanner.rs::run_passive_checks_with_dedup` calls it for each candidate finding. | Passive audit work per response grows with the number of findings in the project. | A VM-work guard bounds the lookup on a project with 20,000 findings. The same findings are created and suppressed. | Not measured |
| 9 | Scope rules are read from the store before each request or candidate at 47 call sites, 26 of them in `quickscan.rs` and 6 in `proxy.rs`. `scope.rs::pattern_matches` compiles a regular expression for each evaluation of a regex rule, and `glob_match` allocates two lowercase strings and two character vectors for each evaluation of a glob rule. | A store read under the connection mutex and repeated pattern setup for every proxied request, crawl candidate and probe. | A scope change or revocation still applies to the next request on every path: a reused rule set is checked against a revision on each use, never against a timer. Revocation fixtures cover each path that reuses rules. | Not measured |
| 10 | `ExchangeDetail::from_parts` encodes four messages as base64 and as lossy text on every `get_exchange`. Twelve scanner baseline loads and the passive check entry point use only the raw bytes, and the passive check reads back the exchange the proxy has just inserted. The detail API also serializes each raw `Vec<u8>` as a JSON array of numbers next to the base64 and text copies. | Several copies of every message for internal readers, and a detail response several times the size of the message. This extends row 4. | Internal readers get raw bytes without presentation copies. The detail response for a 1 MiB body is measured before and after. Every field the desktop and CLI read is still served. | Not measured |
| 11 | `rewrite.rs::replace_bytes_literal` copies a message one byte at a time and returns a full copy when nothing matched. A regex rule is compiled for each message. | Copies and compilation per enabled rule for messages that no rule changes. | A message that no rule changes is not copied. Rewritten bytes are identical, including for input that is not UTF-8. | Not measured |
| 12 | `sessions.rs::is_invalid` and `extract_token_from_response` compile operator patterns for each response. `discovery.rs::extract_passive_surface` compiles fixed patterns on each call. | Pattern compilation on each request of a session-bound crawl and each surface extraction. This extends row 5. | Fixed patterns are compiled once. Operator patterns are reused by pattern text within a bound, with the same matches and the same handling of invalid patterns. | Not measured |
| 13 | `events.rs::NodeEvent` carries whole records. `WsFrameRecorded` holds the raw, base64 and text copies of a frame payload. The broadcast channel clones an event for each subscriber and the 2,048-entry sequenced log retains it. | Memory and copying per frame under WebSocket traffic, and per job update as described under progress checkpoints. | Event bytes per frame are bounded independently of payload size, and a client can still fetch the full frame. Cursor replay and resync behave as before. | Not measured |
| 14 | `App.vue::onNodeEvent` rebuilds the 1,000-row History array for each matching `exchange_recorded` event. For each `finding_recorded` event it searches every loaded finding, and the findings list has no bound. | Work per event that grows with the loaded lists, during the bursts a scan produces. This extends row 4. | Work per event is independent of list length under the 100-events-per-second workload. Ordering, de-duplication and selection are unchanged. | Not measured |
| 15 | `sqlite.rs` opens one connection with default page cache, memory mapping and temporary storage, and prepares each of its statements on every call. `idx_exchanges_project_seq` repeats the index that `UNIQUE(project_id, sequence_num)` already creates, so each insert maintains both. | Statement preparation per call, a second identical index on every insert, and cache behavior on project files larger than the default cache. | Settings and the dropped index are chosen from measurements on a large file. The VM-work guards show unchanged query plans. | Not measured |
| 16 | `sqlite.rs::list_ws_frames` returns every frame of a conversation, each with raw, base64 and text copies, without a limit or cursor. | Memory and response size for long conversations. | Frames are paged with an exclusive cursor, and conversation replay still sees every frame in order. | Not measured |

Outside the product, releases are the limit on how fast a change reaches operators.
Features are released one at a time and a release run takes about 27 minutes. A failed
run holds every queued feature until its failed jobs are rerun. In the last 100 release
runs on 2026-12-04, 20 attempts failed:

| Attempts | Cause |
|---:|---|
| 8 | No hosted macOS arm64 runner was assigned within fifteen minutes |
| 7 | One of four tests failed and passed on the rerun |
| 3 | The Ubuntu ports mirror was mid-sync during `apt-get update` |
| 1 | An artifact upload timed out |
| 1 | The version push was repeated in a rerun |

Most failures were rerun within a minute. One test failure waited 7.5 hours, which is
most of the 8.3 hours the queue spent waiting for reruns over those runs.
`.github/workflows/release-rerun.yml` now reruns the first case without a person. It
reruns the others once when the repository variable `RELEASE_RERUN_FAILED_ONCE` is
`true`, and that is off until someone decides that a test failing once may be retried
before anyone has looked at it.

## Workload matrix

Use synthetic fixtures and loopback targets. Vary one dimension at a time before
combining them; do not accidentally create 100,000 separate 16 MiB bodies.

| Scenario | Fixture dimensions | Main measurements |
| --- | --- | --- |
| History and HTTPQL | 1k / 10k / 100k exchanges; optional manual 1m; common/rare/absent host/path; first/deep pages; simple metadata versus body/regex search | Rows visited/returned, bodies hydrated, DB steps, SQL/lock time, response bytes, p50/p95 |
| Site Map | Repeated traffic to 100 endpoints versus 10k/100k distinct endpoints; many origins/deep paths; findings on old exchanges and timestamp ties | Build/update time, nodes retained/rendered, payload bytes, heap/RSS, scope invalidation |
| Live workbench | Idle, 20/100 events per second, bursts of 10k events; delayed/reordered responses; project/filter/selection changes; disconnect/resync | Refresh count and concurrency, time to visible data, DOM nodes, long tasks, settled heap |
| Concurrent scan/search | Local capture plus expensive History/Site Map/inspector work; small worker count; several jobs and slow store | Status/event/proxy latency, scheduler and lock wait, queue depth, cancellation latency |
| Quickscan progress | 1k / 10k / 50k audit records; browser graph near its cap; 1 versus 50 retained jobs | Bytes cloned/serialized/persisted/sent, time per update, peak memory, restart completeness |
| Large messages | Independently sized 1 KiB / 64 KiB / 1 MiB / 16 MiB text and binary bodies; small/large edit distance; compressed inputs | Decode/token/allocation work, peak memory, output size, truncation and raw-byte fidelity |
| Transport and startup | Fresh/repeated hosts, HTTP/1.1 and HTTP/2, streaming; cold/warm desktop and node launch | DNS/TCP/TLS/upstream/capture time, throughput, first usable UI, memory |

Run database workloads on SQLite and a real PostgreSQL service. Keep cold-start,
cold-database, and warmed-cache measurements distinct. Record actual OS,
architecture, CPU, memory, power mode, toolchain, WebView/browser version, backend
version/settings, commit, fixture sizes, and whether profiling was enabled.

## Profiling boundaries

Follow one user action through input, request scheduling, daemon admission, store
lock wait, SQL, CPU/body processing, serialization, response transfer, JSON parse,
Vue update, and the next paint. Add correlated local development spans for those
boundaries under PERF-01; the existing logging does not yet expose all of them.

Measure operation counts as well as elapsed time: rows visited and returned,
body bytes read/copied, nodes built/rendered, job/event bytes, queue length, and
in-flight requests. Separate target/network latency and deliberate rate-limit
wait from Spidertron processing. Include failure and cancellation paths.

Default diagnostic fields should contain operation names, durations, sizes, and
synthetic fixture labels, not URLs, query expressions, headers, tokens, or bodies.
Profiles stay local unless the operator chooses to share them. Never use captured
operator traffic as public test data.

### UI and native shell

Start with a browser connected to the local node and the DevTools Performance and
Memory panels. Vue's development performance markers can attribute component
work, but production builds are needed for final timings. Repeat the affected
interaction in the native Tauri WebView: browser results do not establish
WebKit/WebView2 behavior. Measure input-to-painted-result, not just API duration.
The planned browser/native regression driver should use the same synthetic
projects, retain traces on failure, and test stable selection and keyboard use.

### Rust and database

Build optimized binaries with symbols for sampling, for example:

```bash
CARGO_PROFILE_RELEASE_DEBUG=1 CARGO_PROFILE_RELEASE_STRIP=false \
  cargo build --locked --release --bins
```

Use Linux `perf`, macOS Instruments, or the native Windows profiler on the
process exhibiting the pause; collect allocation/heap data for memory suspects.
Use SQLite query plans interactively and work counters in regression tests.
For a real PostgreSQL synthetic database, retain
`EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` for representative read queries.

Optional Tokio console support is planned, not currently enabled by `RUST_LOG`:
it requires explicit Tokio tracing features, a subscriber, and the appropriate
development build configuration. Instrumentation must remain opt-in. Moving work
to `spawn_blocking` requires an admission limit and cooperative cancellation;
already-started blocking tasks cannot simply be aborted.

## Tests available now

```bash
# Deterministic UI refresh guards (Node 24; no additional package dependencies).
cd ui
pnpm test:performance
pnpm build
cd ..

# SQL work/body-read guards, also included in cargo test --workspace.
cargo test --locked -p spidertron-store performance -- --nocapture

# Quickscan progress checkpoint guards, also included in cargo test --workspace.
cargo test --locked -p spidertron-proxy progress_checkpoint

# Existing lazy billion-case fuzz-space guard.
cargo test --locked -p spidertron-core huge_cartesian_space_iterates_lazily_in_o1_memory

# Wordlist line index guards, also included in cargo test --workspace.
cargo test --locked -p spidertron-core wordlist

# Exchange column layout and rebuild guards, also included in cargo test --workspace.
cargo test --locked -p spidertron-store layout

# A project file written by a released daemon, opened by the new build.
cargo build --locked --bins
python3 tools/test-release-upgrade.py /path/to/released/spidertrond target/debug/spidertrond

# Full behavior, raw-byte, scope, and loopback integration suite.
cargo test --locked --workspace
```

The UI tests execute the production refresh scheduler under a fake clock. The
store tests execute the real store methods with test-only SQLite hooks; they
count virtual-machine work, reject raw-body reads and count the database pages a
listing fetches, rather than guessing from
elapsed time or matching a complete `EXPLAIN QUERY PLAN` string. SQL plan text is
not a stable interface. Existing correctness fixtures remain necessary: a fast
query that drops old endpoints or changes cursor boundaries is a regression.

The UI guards run in both CI and release preparation. Rust guards run as part of
the existing workspace suite on all six native build targets. Test-only hooks
reuse the pinned rusqlite dependency and do not add a production dependency.

### Opt-in timing measurements

The ignored store measurement test uses a deterministic synthetic corpus,
warmup, repeated samples, and machine-readable output. Run it alone in release
mode after building, with the same machine settings for baseline and candidate:

```bash
mkdir -p tmp/performance
git rev-parse HEAD > tmp/performance/commit.txt
rustc -Vv > tmp/performance/rustc.txt
cargo test --locked --release -p spidertron-store profile_summary_pages_and_site_map \
  -- --ignored --nocapture --test-threads=1 > tmp/performance/summary-paging.txt
```

The measurements cover summary paging and full paged Site Map construction over
10k/100k exchanges with 128 distinct endpoints, two warmups, and eleven samples.
The warm in-memory corpus does not
model disk latency, database lock contention, high-cardinality trees, network
transfer, or native rendering. Preserve the output together with machine/backend
metadata and the exact dataset configuration; do not publish workstation paths,
credentials, or operator capture data.

## Regression policy and completion gates

Default CI checks deterministic resource contracts: bounded database work and
body reads, bounded request concurrency/queueing, progress under sustained
events, correct disposal, and unchanged results. Do not add millisecond deadlines
to shared-runner unit tests as a substitute for those contracts.

PERF-01 adds a controlled baseline/candidate job for latency, throughput, and peak
memory. Run optimized builds, warm up, collect repeated samples and p50/p95, and
compare identical workloads on the same hardware/backend. Calibrate explicit
budgets from those results. A timing failure should require both a meaningful
relative change and a minimum absolute change, reproduced in another sample
set. Keep first-use and steady-state budgets separate, and retain machine-readable
results and profiles for diagnosis. Budget updates need an explanation and
before/after evidence; they must not silently absorb regressions.

For each optimization: reproduce and profile the slow operation, choose the
dominant cost, implement one bounded change, verify semantic fixtures and the
resource guard, then compare before/after profiles. Stop optimizing that path
when the dominant cost moves elsewhere. Keep PERF requirements in-progress until
their own acceptance criteria pass; these initial guards do not close PAR-30's
large-project, PostgreSQL, disk-pressure, or native responsiveness requirements.

## Framework references

- [Vue performance guide](https://vuejs.org/guide/best-practices/performance.html): profiling markers, virtualized lists, and shallow immutable state.
- [Tokio blocking-task guidance](https://docs.rs/tokio/latest/tokio/task/fn.spawn_blocking.html): bounded CPU concurrency and cancellation limitations.
- [Tokio tracing setup](https://tokio.rs/tokio/topics/tracing-next-steps): explicit console instrumentation requirements.
- [SQLite query-plan guide](https://www.sqlite.org/eqp.html): index diagnosis and unstable plan text.
- [rusqlite 0.32.1 statement counters](https://docs.rs/rusqlite/0.32.1/rusqlite/enum.StatementStatus.html): VM work, scan, and sort counters.
- [PostgreSQL EXPLAIN guide](https://www.postgresql.org/docs/current/using-explain.html): actual execution and machine-readable plan analysis.

## Quickscan progress checkpoints

Before this change every mutation of a running job serialized the whole job record,
wrote it to the store and broadcast it as a `quick_scan_updated` event. The record
contains the active-check ledger, so each save grew with the audit, and the node's
2,048-event replay buffer and every `/api/ws` client received the same snapshots.

A running job now publishes through checkpoints. The runner's live record is always
current and the job endpoints return it. The first update, each status or phase
change, and every paused or terminal state are saved and sent immediately. Other
progress shares one saved report and one event per 250 ms, and a trailing task
publishes the latest record within one interval. A graceful stop saves pending
progress first.

Two synthetic jobs compare per-update publication with checkpoints. Both end with
the same report, and in both the terminal event is the last one sent.

| Job | Progress updates | Publication | Reports saved | Report bytes written | Events | Elapsed, median (range) |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Crawl and basic active audit of 150 loopback pages, 2,703 ledger records, 744,920-byte final report | 391 | every update | 392 | 129,281,420 | 391 | 1,092 ms (1,021–2,203) |
| | | checkpoints | 6–9 | 1,672,252–3,115,587 | 5–8 | 813 ms (735–1,385) |
| Passive audit of 400 recorded responses, 75,456-byte final report | 402 | every update | 403 | 25,703,520 | 402 | 161 ms (133–248) |
| | | checkpoints | 3 | 80,026 | 2 | 86 ms (70–136) |

Counts with per-update publication are identical in every run. Checkpoint counts
follow elapsed time, so they vary with the machine. These are six optimized-build
samples on an Intel Core Ultra 7 165H (22 logical CPUs) under Linux with Rust
1.91.1, an in-memory SQLite store and one event subscriber, while other builds were
running on the same machine. Elapsed time is informational. The runs do not measure
disk latency, PostgreSQL, WebSocket transfer or desktop rendering.

```bash
cargo test --locked --release -p spidertron-proxy --test integration progress_checkpoints \
  -- --include-ignored --nocapture --test-threads=1
```

Each run prints one JSON record per job and publication mode. The same test target
holds the default guard: with checkpoints, a 400-item audit may save one report per
elapsed interval plus the initial record, the first update and the terminal state,
whatever the item count. A 300-item audit started through a node's API meets the
same bound on SQLite and, in `tools/test-postgres-runtime.sh`, on PostgreSQL 16.
One local PostgreSQL run applied 302 updates and saved 6 reports in 818 ms.

Remaining cost: a checkpoint still serializes and sends the whole ledger, so bytes
per checkpoint grow with the audit, and a job lasting many intervals still writes
its ledger many times. After a crash, the saved counters and ledger of an
interrupted job can trail its last progress by one interval. The planned next step
stores ledger rows append-only and sends compact progress events.

## Wordlist payloads

A fuzz job builds one request at a time from an index into its payload sources.
For a wordlist file, each request of a Sniper job used to read the whole file four
times: three times to count its lines and once to pick the line. A job over a wordlist of N
lines therefore read N files, and a wordlist that was not valid UTF-8 was refused.

A wordlist source now scans its file once, keeping the byte offset of every 256th
line, which is eight bytes of memory per 256 lines. Each request seeks to the
nearest recorded line and reads forward, so it costs the same for the first line
and the last. The source checks the size and modification time of the file on each
access and scans again when either has changed. Lines are raw bytes with the
boundaries of `str::lines`, so text wordlists yield the same payloads as before.

| Wordlist | Cases | Whole file read per case | Line index |
| --- | ---: | ---: | ---: |
| 2,000 lines, 36 KB | 2,000 | 166 ms (164–168) | 18 ms (16–18) |
| 20,000 lines, 360 KB | 20,000 | 14,668 ms (14,637–14,974) | 170 ms (164–171) |
| 200,000 lines, 3.6 MB | 200,000 | not run | 1,615 ms (1,604–1,655) |
| 2,000,000 lines, 36 MB | 2,000,000 | not run | 16,794 ms (16,508–16,911) |

Times are for building every request of a one-position Sniper job, without sending
it: median and range of three optimized-build runs on an Intel Core Ultra 7 165H
under Linux with Rust 1.91.1 and the wordlist on a local ZFS dataset. The
whole-file column is a reference in the test that repeats the four reads the old
code made. The old code itself took 20.1 s for the 20,000-line list on the same
machine while another build was running. With the index a case costs about 8
microseconds at every size. The runs do not measure a network filesystem, Windows
or macOS file opening, or the requests themselves.

```bash
cargo test --locked --release -p spidertron-core --lib profile_wordlist -- --ignored --nocapture
```

Remaining cost: each Sniper case still makes four `stat` calls and opens the file
once.
A same-size rewrite of the wordlist within one tick of the file system's clock is
not noticed.

## Site Map desktop viewport

A disposable SQLite project with one origin, 100 directories, and 100,000 distinct saved endpoints had 100,101 expanded tree rows. Both engines reached the last endpoint with End, selected its neighbor, and returned to a directory after opening its context menu and scrolling it offscreen. Collapsing the tree left one mounted row. The desktop bundle used the published Linux v0.1.138 daemon for these runs.

| Engine | Tree viewport | Mounted rows at end | Open | Expand all | End to last row |
| --- | ---: | ---: | ---: | ---: | ---: |
| Chromium | 194 px | 11 | 918 ms | 36 ms | 35 ms |
| WebKitGTK 4.1 | 493 px | 22 | 1,749 ms | 138 ms | 57 ms |

Times are single local measurements through two animation frames. The two engines ran with different viewport heights. Chromium reported 1.46 MB of used JS heap after garbage collection before opening the tree, 41.90 MB after collapse, and 3.53 MB one second after leaving the Site Map. The Linux WebKitGTK run measured row and focus behavior in an ephemeral WebView. Native heap recovery and compositor traces remain open.

Build the UI and run `python3 tools/test-sitemap-reports.py /path/to/spidertrond --tree-viewport chromium`. For the Linux native engine use `xvfb-run -a python3 tools/test-sitemap-reports.py /path/to/spidertrond --tree-viewport webkit`.

## Listings and message bodies

SQLite stores the columns of a row in the order the table declares them. A value
too large for its page continues on a chain of overflow pages, and SQLite follows
the whole chain to reach a column declared after that value. `exchanges` declared
its request, response and header columns before the source, actor, flag, tag, note
and timestamp columns that every summary query selects. A History page, a Site Map
build and each candidate batch of a History search therefore fetched one database
page for every four kibibytes of every listed message, although none of them
selects a message. The earlier guards could not see it: the statements run the
same VM steps whatever the message size, and they never read a message column.

New project files declare the seven message columns last. A file with the earlier
layout is rebuilt the first time this version opens it, by SQLite's procedure for
changes that `ALTER TABLE` cannot make. With foreign key enforcement off, one
transaction creates a table with the current definition, moves the rows into it
with their row identifiers, drops the old table, renames the new one and recreates
the indexes. It commits only if the row count and the foreign key check give the
results they gave before it. A file with a column this version does not know is
left as it is. So is a file whose rebuild fails for any reason: the node reports
the reason on standard error and runs on the earlier layout. The check is on the
layout, not on a version number, so a file that gains a column through
`ALTER TABLE` in a later version is rebuilt once more.

| Response size | Project file | Pages fetched for a 64-row page | 64-row page | Site Map of 512 exchanges |
| --- | ---: | ---: | ---: | ---: |
| 16 KiB, earlier layout | 8.7 MiB | 709 | 0.14 ms (0.14–0.15) | 4.68 ms (4.43–5.10) |
| 16 KiB | | 69 | 0.13 ms (0.12–0.27) | 1.42 ms (1.31–1.42) |
| 256 KiB, earlier layout | 128.7 MiB | 4,549 | 5.61 ms (5.51–7.04) | 48.78 ms (44.98–54.96) |
| 256 KiB | | 69 | 0.13 ms (0.12–0.15) | 1.21 ms (1.20–1.54) |
| 1 MiB, earlier layout | 513.1 MiB | 16,837 | 24.80 ms (23.33–25.00) | 222.64 ms (218.11–234.42) |
| 1 MiB | | 69 | 0.22 ms (0.10–0.23) | 1.30 ms (1.27–2.71) |

Medians and ranges of three optimized-build runs on an Intel Core Ultra 7 165H
under Linux with Rust 1.91.1: 512 exchanges in a project file on a local ZFS
dataset, with a warm operating-system cache. Page counts are what the connection
asked its pager for and are the same in every run. The responses are zero bytes,
which this file system compresses, and every page came from memory, so the times
for the earlier layout are a lower bound: on a cold cache each of those pages is a
read. The runs do not measure the desktop, or PostgreSQL, which stores large values
out of line and did not have this cost.

The rebuild runs before the node accepts requests, and an interrupted rebuild
leaves the earlier file. Until it commits, the write-ahead log holds a copy of the
table, so it needs that much free disk space. Rows move in steps of 64 and each
step reuses the pages the previous one freed, so the file itself grows by about the
size of 64 exchanges.

| Project file | Rebuild | Write-ahead log at its largest | File afterwards |
| --- | ---: | ---: | ---: |
| 8.7 MiB | 89 ms (83–116) | 8.6 MiB | 9.6 MiB |
| 128.7 MiB | 1,125 ms (1,110–1,171) | 129.3 MiB | 144.6 MiB |
| 513.1 MiB | 4,342 ms (4,085–4,494) | 516.1 MiB | 577.0 MiB |

```bash
cargo test --locked --release -p spidertron-store --lib profile_listings_by_body_size \
  -- --ignored --nocapture --test-threads=1
```

The default guard `listings_do_not_walk_message_bodies` builds one fixture in both
layouts with 128 KiB responses and allows a 64-row page six pages per row. The page
fetches 68 or 69 pages on the current layout and 2,500 on the earlier one, which
shows that the count sees message pages. `sqlite_layout_tests.rs` rebuilds files in
the layouts of the first release and of the last one before this change, and
compares every row of every table before and after. It also checks references,
indexes, the integrity check, the size of the file and of the log, and the cases
in which a file is left alone. `tools/test-release-upgrade.py` does the comparison
with a project file that a released daemon wrote: the v0.1.37 Linux build recorded
15 proxied exchanges with 63 findings, and this build rebuilt the file in 19 ms
with every row intact.

Remaining cost: the summary queries still read each row's main page and its index
entry, and a detail request still reads and copies whole messages (row 10).
