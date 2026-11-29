# Spidertron - Features

> Living feature specification following the [features.md](https://features.md/) format.
> Stability values are strictly `stable`, `in-progress`, or `planned`.
>
> **Phase 1 Focus:** Single-machine working version (local Rust node + Tauri/Vue desktop client + CLI) delivering Burp/Caido-caliber low-level bug-hunting workflows, project-isolated PostgreSQL-compatible SQLite storage, complete request/response logging, and named attributions linked to project tasks.
> **Phase 2+ Focus:** Hybrid `libp2p` node network, manual peering/access tiers, `nweb` & multi-artifact scan sharing, PostgreSQL backend driver, and Ethereum reputation / `scantoken` integration.

## Features — Project Infrastructure

### Build Identity & Per-Push CI Pipeline
- **Stability**: stable
- **Description**: Reproducible build metadata (`--version`, `--about`, `SOURCE_DATE_EPOCH`, git commit hash) embedded across `spidertron`, `spidertrond`, and `spidertron-desktop`, plus GitHub Actions CI running on every push to `main` and pull request.
- **Properties**:
  - `spidertron`, `spidertrond`, and `spidertron-desktop` expose consistent `--version` (`<bin> <major.minor.patch>`) and `--about` (version, commit hash, UTC compile timestamp honoring `SOURCE_DATE_EPOCH`)
  - Control API `/api/status` and the desktop UI surface live running build version, revision, and compile time
  - `.github/workflows/ci.yml` verifies Rust workspace tests/binaries, `site/` strict-CSP checks, `pnpm --frozen-lockfile` Vue build, and native Linux Tauri v2 compilation on every push
- **Test Criteria**:
  - [x] `spidertron`, `spidertrond`, and `spidertron-desktop` print valid `--version` and `--about` locally (with `SOURCE_DATE_EPOCH` override)
  - [x] `python3 tools/check-site.py`, `cargo test --workspace`, `pnpm --dir ui build`, and `cargo build --manifest-path src-tauri/Cargo.toml` pass locally
  - [x] GitHub Actions `CI — Build & Verify` workflow completes green on `main` (run `46268659333`: UI/site 13s, Rust workspace 1m8s, Linux Tauri desktop 2m55s)

### Release Packaging & Hardened Website Installer
- **Stability**: stable
- **Description**: Deterministic Linux x86_64 release tarball packager (`tools/package-release.sh` + `tools/gzip-release.py`) and user-level checksum-verifying installer (`site/install.sh`, mirrored at root `install.sh` and linked from `spidertron.org`) requiring zero `sudo`.
- **Dependencies**: Build Identity & Per-Push CI Pipeline, Project Website (spidertron.org)
- **Properties**:
  - Packages version-matched release binaries (`spidertron`, `spidertrond`, `spidertron-desktop`), icons, `LICENSE`, and release `README.md` into a deterministic POSIX ustar `.tar.gz` plus `.sha256` enforcing the built-in updater's archive size ceiling
  - `install.sh` downloads strictly over HTTPS TLS 1.2+ (`curl --proto '=https' --tlsv1.2`), validates 64-hex SHA-256 checksums before extraction (`--no-same-owner --no-same-permissions`), selftests `--version` on all three binaries, atomically replaces binaries via `mktemp` + `mv -fT` (safe while `spidertrond` is running), installs `org.spidertron.Spidertron.desktop` + matching hicolor icons (removing legacy `spidertron.desktop`), and manages `.spidertron-auto-update` (opt-out via `SPIDERTRON_NO_AUTO_UPDATE=1`)
  - `spidertron.org` Downloads section surfaces `curl -fsSL https://spidertron.org/install.sh | bash` under strict zero-`'unsafe-inline'` CSP alongside `/install.sh` inspection and direct GitHub Release tarball links
- **Test Criteria**:
  - [x] `tools/package-release.sh` produces a deterministic ustar `.tar.gz` (14.3 MiB, <= 32 MiB cap) and `.sha256` verified byte-identical across repeated runs with `SOURCE_DATE_EPOCH`
  - [x] `tools/release-smoke.py` verifies default install, space-containing custom install prefix, `SPIDERTRON_NO_AUTO_UPDATE=1`, live running `spidertrond` hot-upgrade without `ETXTBSY`, zero-warning `desktop-file-validate`, desktop/icon/license files, tampered SHA-256 rejection, and path metacharacter rejection
  - [x] `python3 tools/check-site.py`, `python3 tools/test-gzip-release.py`, and headless Chrome verify `site/install.sh` == `install.sh`, bash syntax, and strict CSP compliance

### Hardened Built-In Self-Updater
- **Stability**: stable
- **Description**: Zero-shell, zero-`sudo`, certificate-verifying Linux self-updater (`crates/spidertron-core/src/updater.rs`) integrated across `spidertron update [--check]`, `spidertrond` Control API (`/api/update*`), automatic marker-gated background checks (startup + every 24h), and the desktop About & Updates modal.
- **Dependencies**: Release Packaging & Hardened Website Installer, Local Node Daemon & Control API, Tauri + Vue.js Desktop Client
- **Properties**:
  - Queries only `pierce403/spidertron` latest stable release over certificate-verifying `rustls` + `webpki-roots` HTTPS (HTTPS required on every redirect; never reuses the proxy's insecure target TLS verifier)
  - Accepts only strict numeric `vMAJOR.MINOR.PATCH` stable tags (rejecting drafts, prereleases, equal versions, and downgrades) and builds download URLs strictly from the validated tag
  - Verifies 64-hex SHA-256 before decompressing a bounded (`<= 32 MiB` compressed / `<= 128 MiB` unpacked) POSIX ustar archive extracting only `spidertron`, `spidertrond`, and `spidertron-desktop` (rejecting symlinks, devices, extensions, and duplicates)
  - Acquires Unix `flock` on `.spidertron-update.lock` (`O_NOFOLLOW`), enforces user-owned regular files, stages sibling temp files, validates `--version` on all three candidates, rechecks `(dev, ino)` before atomic `rename`, and never force-restarts running sessions
  - Automatic background updates activate strictly when `.spidertron-auto-update` exists beside the executable and opt out cleanly via `--no-auto-update` or `SPIDERTRON_NO_AUTO_UPDATE=1`
- **Test Criteria**:
  - [x] Unit tests verify semver/tag rules, HTTPS redirect enforcement, SHA-256 mismatch rejection, ustar symlink/duplicate rejection, marker opt-out, and fail-closed atomic trio swap (`spidertron-core::updater`)
  - [x] `packaged_update_smoke` extracts, validates, and atomically installs all three real release binaries from `tmp/release/spidertron-linux-x86_64.tar.gz` over older executables
  - [x] Control API `/api/update` integration test, CLI `spidertron update --help`, Vue UI `pnpm build`, and native `spidertron-desktop` compile & pass cleanly (`cargo test --locked --workspace`)

### Tag-Driven Release Pipeline & Publishing
- **Stability**: stable
- **Description**: Automated GitHub Actions release workflow (`.github/workflows/release.yml`) triggered on `v*` tags (and dry-run `workflow_dispatch`), plus operator update/release documentation (`docs/UPDATES.md`, `docs/RELEASE-v0.1.0.md`).
- **Dependencies**: Build Identity & Per-Push CI Pipeline, Release Packaging & Hardened Website Installer, Hardened Built-In Self-Updater
- **Properties**:
  - Builds locked `--release` CLI, daemon, Vue UI (`pnpm --frozen-lockfile`), and Linux Tauri v2 desktop binaries with reproducible `SOURCE_DATE_EPOCH`
  - Enforces tag-to-binary version match (`v$(spidertron --version)`) and required `docs/RELEASE-v<version>.md` release notes
  - Runs both `tools/release-smoke.py` and `spidertron-core::updater::tests::packaged_update_smoke` against the exact packaged tarball BEFORE publishing via least-privilege `publish` job (`gh release create --verify-tag --latest`)
- **Test Criteria**:
  - [x] `.github/workflows/release.yml`, `docs/UPDATES.md`, and `docs/RELEASE-v0.1.0.md` pass syntax, site, and packaging checks locally
  - [x] Tagged release `v0.1.0` built, verified (`release-smoke.py` + `packaged_update_smoke`), and published `spidertron-linux-x86_64.tar.gz` (16.26 MiB) + `.sha256` live on GitHub Releases (run `46271027964`), verified live with `install.sh` and `spidertron update --check`

### Project Website (spidertron.org)
- **Stability**: in-progress
- **Description**: Zero-dependency static project homepage hosted via Cloudflare (`wrangler.jsonc` Static Assets / Pages-compatible `site/`) for `spidertron.org`, with a short factual product description, current capabilities, Linux installation, and source/documentation links.
- **Properties**:
  - Serves semantic, accessible, responsive static HTML/CSS/SVG from `site/`; the source has no third-party runtime dependencies or trackers and is portable across Cloudflare Workers Static Assets, Cloudflare Pages, and any standard static host
  - Uses the approved orange spider icon and graphite/orange palette across the website, favicons, and desktop UI/native icon exports; `site/assets/spidertron.svg` is the editable master
  - Features the detailed robotic mascot on the homepage with responsive WebP images and in the 1200x630 PNG referenced by Open Graph and Twitter metadata
  - Keeps the homepage to product, features, and installation sections; no marketing quips, interactive demo, roadmap narrative, or repeated pitches
  - Enforces a strict zero-`'unsafe-inline'` Content-Security-Policy and security headers via `site/_headers` with externalized `/assets/site.css` and `/assets/site.js`
  - Provides Linux package availability, a copyable installer command, direct tarball/checksum links, and automatic-update opt-out documentation
  - Configures Cloudflare deployment via root `wrangler.jsonc` pointing directly at `./site` for `spidertron.org/*`
- **Test Criteria**:
  - [x] `wrangler.jsonc`, `site/index.html`, `site/404.html`, `site/_headers`, `site/robots.txt`, `site/sitemap.xml`, and `site/assets/*` pass JSON/XML/HTML/strict-CSP checks
  - [x] Native icon exports and the website/UI master SVG are synchronized; the social card is a 1200x630 PNG whose SVG source embeds the current robot (`tools/check-site.py`)
  - [x] Desktop and narrow-screen renders inspected; static checks verify local links, heading structure, and compliance with the site's strict CSP
  - [ ] Cloudflare deployment is live and `https://spidertron.org` serves over HTTPS with security headers verified

## Features — Phase 1: Single-Machine Attack Proxy Harness

### Local Node Daemon & Control API
- **Stability**: stable
- **Description**: Local Rust daemon (`spidertrond`) and embeddable `NodeRuntime` library hosting the proxy/storage/testing engines, local Ed25519 node identity, Phase 2 peer seam, and localhost HTTP + WebSocket Control API.
- **Properties**:
  - Binds control API to `127.0.0.1` by default with bearer token authentication (header or WebSocket query param)
  - Generates and persists an Ed25519 local node identity and manages isolated projects & active tasks
  - Streams live traffic, intercept queue, fuzz job, finding, and action events over `/api/ws`
- **Test Criteria**:
  - [x] Daemon starts cleanly on a single machine, initializes a default project, and responds to `/api/health` and `/api/status` (`api_integration` + live E2E)
  - [x] Control API rejects unauthenticated requests with `401` when bearer auth is enabled (`api_integration`)
  - [x] WebSocket client connects live and receives real-time events as proxied traffic arrives (verified with live Vue UI + Chrome)

### Project Isolation, Named Attribution & Task Management
- **Stability**: stable
- **Description**: Project-driven data partitioning with named actor attributions (`human`/`agent`/`browser`/`engine`), project task management, and a full audit ledger across every request and control mutation.
- **Properties**:
  - Every entity (`exchanges`, `ws_frames`, `replay_sessions`, `replay_entries`, `scope_rules`, `rewrite_rules`, `fuzz_jobs`, `fuzz_results`, `findings`, `tasks`, `actions`) is partitioned by `project_id`
  - Every outbound/inbound request across Proxy, Intercept, Replay, Automate, Scanner, and CLI records `actor_name`, `actor_kind`, `source`, and optional `task_id` (supporting `X-Spidertron-Actor`/`X-Spidertron-Task` headers and HTTP proxy `Basic actor:task_id` attribution)
  - Every control action records an immutable row in `actions` linked to actor, task, and target entity
- **Test Criteria**:
  - [x] Project 2 queries never see Project 1 exchanges, tasks, rules, or actions (`spidertron-store` unit test + `api_integration`)
  - [x] Proxied requests with agent proxy auth (`actor:task_id`) strip hop-by-hop `Proxy-Authorization` upstream while stamping `actor_name` and `task_id` in SQLite (`spidertron-proxy` integration + live E2E)
  - [x] Actions ledger records and filters mutations by `actor_name` and `task_id` (`api_integration` + live E2E)

### MITM HTTP/HTTPS Proxy Engine
- **Stability**: stable
- **Description**: Custom Rust intercepting proxy (`crates/spidertron-proxy`) supporting explicit HTTP proxying, HTTPS `CONNECT` TLS MITM via a locally persisted Root CA, and upstream proxy chaining while preserving exact raw wire bytes.
- **Dependencies**: Local Node Daemon & Control API
- **Properties**:
  - Generates and persists a local Root CA with exportable PEM/DER certificates and caches dynamically signed per-host leaf certificates (`rcgen` + `rustls`)
  - Handles HTTP/1.1 requests, responses, chunked transfer encoding, `Connection: close`, and HTTPS `CONNECT` tunneling cleanly
  - Captures and forwards exact raw request/response wire bytes without silently normalizing header casing, duplicate headers, or framing
  - Supports upstream proxy chaining (`CONNECT`) and configurable listen address
- **Test Criteria**:
  - [x] Proxies plain HTTP and HTTPS traffic against local loopback test servers with leaf certs validated against Spidertron's exported Root CA (`spidertron-proxy::integration`)
  - [x] Preserves raw header casing (`x-CuStOm-CaSe`), duplicate headers, and exact byte sequences end-to-end (`spidertron-core` + `spidertron-proxy::integration`)
  - [x] Handles `Connection: close`, chunked responses, and concurrent loopback sessions cleanly (verified via integration & live E2E)

### Raw-Byte Request/Response History & PostgreSQL-Compatible Store
- **Stability**: stable
- **Description**: Project-scoped SQLite persistence (`crates/spidertron-store`) logging EVERY outbound request and inbound response across all modules, designed with PostgreSQL-compatible SQL DDL and a backend-agnostic `ProjectStore` trait.
- **Dependencies**: MITM HTTP/HTTPS Proxy Engine, Project Isolation, Named Attribution & Task Management
- **Properties**:
  - Logs 100% of outbound request bytes and inbound response bytes across Proxy, Intercept, Replay, Automate, Scanner, and CLI with timestamps, timings, headers, scope flags, actor attribution, and task linkage
  - Uses standard PostgreSQL-compatible schema design (`TEXT` UUID PKs, `BIGINT`, `BLOB`/`BYTEA` dialect mapping, explicit FKs, zero SQLite-only `AUTOINCREMENT`/`ROWID` queries) behind the `ProjectStore` trait
  - Supports filtering by host, method, path, status range, content type, source, actor, task, scope, WebSocket flag, and substring/regex search over raw headers and bodies
  - Supports tagging/annotating exchanges and exporting deterministic content-addressed `ScanArtifactEnvelope` JSON
- **Test Criteria**:
  - [x] Schema DDL generates cleanly for both SQLite (`BLOB`) and PostgreSQL (`BYTEA`) without SQLite-only keywords (`spidertron-store::schema`)
  - [x] Filter queries accurately match host, method, source, actor, task, scope, and raw body substring/regex patterns (`spidertron-store::sqlite` + live E2E)
  - [x] Retrieving an exchange returns exact raw outbound and inbound bytes identical to wire traffic (`spidertron-store::sqlite` + `spidertron-proxy::integration`)

### Live Traffic Intercept
- **Stability**: stable
- **Description**: Real-time pause/inspect/edit/forward/drop queue for in-flight HTTP requests, HTTP responses, and WebSocket frames.
- **Dependencies**: MITM HTTP/HTTPS Proxy Engine, Local Node Daemon & Control API
- **Properties**:
  - Global intercept toggle holds matching in-flight traffic (with optional response-intercept and in-scope-only toggles) and drains/forwards all held items cleanly when toggled off
  - Operator can edit raw bytes of a paused item (with optional automatic `Content-Length` recalculation) before forwarding
  - Operator can drop any paused item cleanly without stalling proxy workers
- **Test Criteria**:
  - [x] Enabling intercept holds an in-flight request until forwarded via control API (`spidertron-proxy::integration`)
  - [x] Editing raw bytes in an intercepted request delivers the exact modified bytes and updated `Content-Length` to the upstream test server (`spidertron-proxy::integration`)
  - [x] Toggling intercept off drains and auto-forwards held items cleanly (`InterceptController::set_config`)

### Raw Request Replay (Repeater)
- **Stability**: stable
- **Description**: Low-level interactive raw TCP/TLS HTTP request editor and sender (Burp Repeater / Caido Replay equivalent) with multi-tab sessions, revision history, and response diffing.
- **Dependencies**: Local Node Daemon & Control API, Raw-Byte Request/Response History & PostgreSQL-Compatible Store
- **Properties**:
  - Sends user-edited raw request bytes directly over TCP/TLS to a configurable target host, port, and TLS toggle without high-level client normalization
  - Provides explicit toggle for automatic `Content-Length` recalculation vs. raw manual framing control
  - Persists multi-tab sessions, per-tab send history, timings, and logs every replayed exchange into project history with attribution and parent lineage
- **Test Criteria**:
  - [x] Replays raw requests verbatim and records new responses, timings, and history entries (`spidertron-proxy::integration` + live E2E)
  - [x] Preserves non-standard raw headers when auto-update is disabled and recalculates `Content-Length` cleanly when enabled (`spidertron-core::http` + `spidertron-proxy::integration`)

### Scope & Match/Replace Engine
- **Stability**: stable
- **Description**: Project-scoped include/exclude target rules and ordered Match/Replace rewrite rules applied transparently across proxy, intercept, and scanning workflows.
- **Dependencies**: MITM HTTP/HTTPS Proxy Engine
- **Properties**:
  - Scope rules support include/exclude with exclude precedence across scheme, host glob/regex, port, and path
  - Match/Replace rules support literal and regex rewrites on request/response first line, headers, body (with `Content-Length` update), or raw bytes
  - Out-of-scope targets are strictly refused by the active scanner
- **Test Criteria**:
  - [x] Scope matcher correctly evaluates include, exclude override, glob, and regex patterns (`spidertron-core::scope`)
  - [x] Request and response Match/Replace rules rewrite headers and bodies deterministically (`spidertron-core::rewrite`)

### Decoder & Inspector Workbench
- **Stability**: stable
- **Description**: Fast chained encoding, decoding, hashing, JWT inspection, and hexdump utilities available offline via CLI, over `/api/decoder/apply`, and in the UI.
- **Properties**:
  - Supports chained pipelines across URL, Base64/Base64URL, Hex, HTML, Gzip/Deflate, Unicode escapes, MD5/SHA-1/SHA-256, JWT header/payload decode, and canonical Hexdump
- **Test Criteria**:
  - [x] Round-trip encode/decode unit tests pass across all supported codecs including binary edge cases and JWTs (`spidertron-core::codec`)
  - [x] Chained pipeline transformations execute deterministically over `/api/decoder/apply` (`api_integration`)

### Automate / Fuzzer (Intruder-Class)
- **Stability**: stable
- **Description**: Concurrent parameterized raw-request fuzzer supporting `§marker§` positions, Sniper / Battering Ram / Pitchfork / Cluster Bomb modes, concurrency & delay bounds, pause/resume/cancel, grep matching, and full history logging.
- **Dependencies**: Raw Request Replay (Repeater), Scope & Match/Replace Engine
- **Properties**:
  - Supports Sniper, Battering Ram, Pitchfork, and Cluster Bomb payload strategies over raw byte templates
  - Enforces bounded concurrency (`Semaphore`), configurable delay ms, and pause/resume/cancel job controls
  - Logs every fuzz request+response into `exchanges` as well as `fuzz_results` (status, bytes, words, lines, latency, grep match) with actor/task attribution
- **Test Criteria**:
  - [x] All four attack modes generate exact expected permutations (`spidertron-core::fuzzer`)
  - [x] Loopback Cluster Bomb job respects concurrency, matches grep pattern accurately, and logs all requests to `exchanges` and `fuzz_results` (`spidertron-proxy::integration`)

### Passive & Active Scanner + Extensible Harness
- **Stability**: stable
- **Description**: Modular vulnerability discovery harness running asynchronous passive analyzers over captured traffic and bounded scope-enforced active probes on demand via extensible Rust check traits.
- **Dependencies**: Raw-Byte Request/Response History & PostgreSQL-Compatible Store, Raw Request Replay (Repeater), Scope & Match/Replace Engine
- **Properties**:
  - Passive checks run without blocking traffic (missing CSP/HSTS/X-Content-Type-Options/clickjacking headers, cleartext HTTP & password forms, active mixed content, server version banners, directory listings, wildcard CORS+credentials, insecure `Set-Cookie` flags, `alg: none` JWTs, leaked secrets/keys, verbose stack/SQL errors) with per-exchange deduplication and optional origin-level deduplication for site-wide header/transport checks during crawls
  - Active scanner strictly requires explicit `include` project scope, logs every probe exchange, and emits verifiable findings linked to source `exchange_id`
- **Test Criteria**:
  - [x] Passive engine detects seeded insecure cookies, missing CSP, and exposed secret patterns on loopback test fixture (`spidertron-proxy::integration`)
  - [x] Extended baseline checks detect cleartext password forms, server version banners, directory listings, and verbose errors with per-origin header dedup (`spidertron-node::api_integration`)
  - [x] Active scanner refuses out-of-scope target, then detects reflected HTML and SQL error anomalies once in-scope (`spidertron-proxy::integration` + live E2E)
  - [x] Every emitted finding references a stored `exchange_id` and attribution metadata

### Quickscan (Domain Auto-Scope, Crawler & Baseline Checks)
- **Stability**: stable
- **Description**: One-step target reconnaissance workflow (`crates/spidertron-core/src/crawl.rs`, `crates/spidertron-proxy/src/quickscan.rs`) that accepts a domain or URL, automatically adds it to project scope (respecting existing `Exclude` rules), crawls in-scope links/resources over raw wire HTTP/HTTPS, populates the Site Map live, and runs baseline passive security checks.
- **Dependencies**: Site Map & Target Endpoint Tree, Scope & Match/Replace Engine, Passive & Active Scanner + Extensible Harness
- **Properties**:
  - Normalizes bare domains (`example.com`, with automatic HTTPS -> HTTP fallback when no explicit scheme/port is given) and explicit URLs/ports (`http://127.0.0.1:8080`)
  - Persists an explicit `Include` scope rule for the target host (and optional `*.domain` when `include_subdomains` is enabled) while strictly refusing excluded targets and never crawling out-of-scope links or excluded paths
  - Performs bounded concurrent BFS crawling (`max_pages`, `max_depth`, `concurrency`, `delay_ms`, cancellable) across seed URLs, `3xx` redirects, `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, HTML links/forms/scripts, and same-origin JS endpoint paths, logging every raw request/response under `source = "crawler"` with actor/task attribution
  - Streams live progress over `/api/ws` (`quick_scan_updated`), exposed via `/api/projects/{pid}/quickscan*`, CLI `spidertron quickscan`, and the Quickscan bar inside `SiteMapView.vue`
- **Test Criteria**:
  - [x] Unit tests verify target normalization, relative/root/protocol-relative URL resolution, HTML/robots.txt/sitemap.xml/JS extraction, and static asset filtering (`spidertron-core::crawl`)
  - [x] Loopback E2E integration test verifies auto-scoping, active `Exclude` rule enforcement, external link isolation, redirect/robots/sitemap/JS discovery, Site Map population, deduped baseline findings, and `quickscan.start` action audit (`spidertron-node::api_integration`)
  - [x] Live CLI smoke test (`spidertron quickscan` + `spidertron sitemap --in-scope`), Vue UI (`cd ui && pnpm build` -> 0 errors, 48.96 kB gzipped), and native Tauri v2 desktop binary (`cargo build --manifest-path src-tauri/Cargo.toml`) pass cleanly

### Site Map & Target Endpoint Tree
- **Stability**: stable
- **Description**: Hierarchical host -> directory -> endpoint Site Map (`crates/spidertron-core/src/sitemap.rs`) derived live from project exchanges, active findings, and scope rules across Control API (`/api/projects/{pid}/sitemap`), CLI (`spidertron sitemap`), and the Vue desktop client (`SiteMapView.vue`).
- **Dependencies**: Raw-Byte Request/Response History & PostgreSQL-Compatible Store, Scope & Match/Replace Engine, Passive & Active Scanner + Extensible Harness
- **Properties**:
  - Builds a deterministic host/directory/endpoint tree from lightweight summary queries (`list_exchange_summaries`, without loading raw request/response blobs) on both SQLite and PostgreSQL backends
  - Evaluates live project scope rules per node, rolls up subtree exchange counts and highest active finding severity (`critical` > `high` > `medium` > `low` > `info`, excluding `false_positive`/`fixed`), and supports `in_scope_only` and `host` filters
  - Supports exact origin + segment-boundary `path_prefix` filtering on `/api/projects/{pid}/exchanges`, one-click `+ Scope` host pinning, raw request/response inspection, Replay/Automate/Active Scan handoff, and content-addressed `endpoint_graph` `ScanArtifactEnvelope` export (`/api/projects/{pid}/sitemap/artifact`)
- **Test Criteria**:
  - [x] Unit tests verify path hierarchy, directory promotion, finding severity rollup, segment-boundary `path_prefix` matching, and live scope/host filtering (`spidertron-core::sitemap`)
  - [x] Control API integration test verifies `/api/projects/{pid}/sitemap`, `in_scope_only=true`, `path_prefix` exchange lookup, and `endpoint_graph` artifact export (`spidertron-node::api_integration`)
  - [x] CLI `spidertron sitemap` and Vue UI `SiteMapView` (`Alt+0`) build cleanly with strict TypeScript (`cd ui && pnpm build`)

### WebSocket Interception & Replay
- **Stability**: stable
- **Description**: Transparent RFC 6455 WebSocket upgrade (`101 Switching Protocols`) proxying, persistent frame logging, live frame interception, and live frame injection.
- **Dependencies**: MITM HTTP/HTTPS Proxy Engine, Raw-Byte Request/Response History & PostgreSQL-Compatible Store
- **Properties**:
  - Detects HTTP `101 Switching Protocols` WebSocket upgrades and proxies masked/unmasked text and binary frames in both directions
  - Persists ordered frame history in `ws_frames` linked to the parent HTTP upgrade exchange and actor/task attribution
  - Supports intercepting in-flight frames and injecting new frames onto live tunnels via `/ws-inject`
- **Test Criteria**:
  - [x] RFC 6455 masked/unmasked text and binary frames round-trip cleanly (`spidertron-core::ws`)
  - [x] Loopback WebSocket 101 tunnel proxies frames end-to-end and persists both directions in `ws_frames` (`spidertron-proxy::integration`)

### Tauri + Vue.js Desktop Client
- **Stability**: in-progress
- **Description**: Native desktop GUI built with Tauri v2 (`src-tauri/`), TypeScript, and Vue 3 (`ui/`, mandatory `pnpm`) that embeds and controls a local `spidertron-node` by default while also working in browser dev mode.
- **Dependencies**: Local Node Daemon & Control API
- **Properties**:
  - Embeds local `spidertron-node` runtime in-process by default (with automatic port fallback and per-session bearer token injected via `get_node_connection` IPC) or attaches to external `SPIDERTRON_API_URL`
  - Provides high-density views for Site Map (`Alt+0`), HTTP History, Intercept, Replay (`Ctrl+Enter` + diff), WebSockets, Automate, Findings, Scope & Match/Replace, Decoder, and Tasks & Attribution Audit with `Alt+0..9` shortcuts
  - Built strictly with `pnpm` (minimal 49-package tree, strict TypeScript `vue-tsc`)
- **Test Criteria**:
  - [x] Frontend builds cleanly with strict TypeScript typechecking (`cd ui && pnpm build` -> 0 errors, 48.96 kB gzipped)
  - [x] Live connected Vue workbench verified in headless Chrome against running `spidertrond`, displaying captured exchanges, attributions, tasks, and findings
  - [x] Native Tauri v2 desktop binary compiles with `custom-protocol` embedded UI assets and passes live `xvfb-run` E2E verification (`spidertrond ready`, Tauri IPC `get_node_connection`, CORS-preflighted authenticated `GET /api/status`, and `/api/ws` live event stream)
  - [ ] Interactive desktop GUI session smoke-tested on local display by operator

### Headless CLI Controller
- **Stability**: stable
- **Description**: Inspectable CLI (`spidertron`) for daemon status, CA cert export, project & task management, attribution audits, history queries, hierarchical Site Map (`sitemap`), one-step Quickscan (`quickscan`), raw request replay, intercept control, scope rules, active scans, and offline decoding.
- **Dependencies**: Local Node Daemon & Control API
- **Properties**:
  - Supports `--api-url`, `--token`, `--project`, `--actor`, `--actor-kind`, `--task`, and `--json` for shell pipelines and autonomous agents
  - Replays raw HTTP request files or stdin directly through `spidertrond` with full logging and attribution
- **Test Criteria**:
  - [x] CLI verified end-to-end against live `spidertrond` for `status`, `ca-export`, `projects create`, `tasks create`, `scope add`, `quickscan`, `sitemap`, `replay`, `history`, `scan`, and `actions` with valid JSON output

---

## Features — Phase 2+: Distributed Node Network & Scan Data Economy

### PostgreSQL Storage Backend Driver
- **Stability**: in-progress
- **Description**: Native `PostgresStore` implementation of `ProjectStore` (`postgres://...`) for large multi-gigabyte scan datasets using the PostgreSQL-compatible SQL schema, plus lossless `migrate_store` SQLite-to-PostgreSQL migration via `spidertrond --migrate-to-postgres`.
- **Dependencies**: Raw-Byte Request/Response History & PostgreSQL-Compatible Store
- **Properties**:
  - Connects via `StorageConfig::Postgres` (`--database-url` / `SPIDERTRON_DATABASE_URL`) and applies `migration_statements(SqlDialect::Postgres)` (`BYTEA` raw blobs)
  - Implements full `ProjectStore` parity across projects, tasks, raw exchanges, WebSocket frames, replay, scope/rewrite rules, fuzz jobs/results, findings, and named action audits
  - Migrates existing SQLite databases (`node_meta`, projects, tasks, exact raw outbound/inbound bytes, attributions, audits) via `migrate_store` and `spidertrond --migrate-to-postgres <URL>`
- **Test Criteria**:
  - [x] `PostgresStore` and `spidertrond --database-url` / `--migrate-to-postgres` compile cleanly across workspace and Tauri desktop builds
  - [x] Lossless `migrate_store` roundtrip preserves node identity, binary request/response bytes, actor attributions, tasks, and scope rules (`spidertron-store::compliance_tests`)
  - [ ] `SPIDERTRON_TEST_PG_URL` compliance suite verified against a live PostgreSQL server instance

### Hybrid libp2p Node Discovery & Crawling
- **Stability**: planned
- **Description**: `libp2p`-based peer-to-peer networking layer enabling Spidertron nodes to advertise, discover, and crawl public/open network peers without a single point of failure.
- **Dependencies**: Local Node Daemon & Control API
- **Properties**:
  - Nodes identify with persistent cryptographic peer IDs over `libp2p` transports (noise/TLS encrypted, multiplexed)
  - Supports crawlable peer discovery and dataset catalog advertisement across the open network
  - Disabled / local-only by default until explicitly enabled by the operator
- **Test Criteria**:
  - [ ] Two or more local Spidertron nodes discover each other over `libp2p` and exchange signed capability advertisements
  - [ ] A crawler enumerates reachable peers and advertised dataset catalogs in a local multi-node test network

### Manual Peering & Tiered Access Control
- **Stability**: planned
- **Description**: Manually configured peering relationships and capability/ACL tiers allowing operators to grant private or elevated scan-data access to trusted peers alongside the open crawlable network.
- **Dependencies**: Hybrid libp2p Node Discovery & Crawling
- **Properties**:
  - Supports explicit allowlisted peer multiaddrs/peer IDs with configurable access levels (e.g., public, trusted-squad, read/write, private-only)
  - Enforces per-tier authorization on dataset queries, task coordination, and private artifact retrieval
  - Prevents private-tier artifacts from leaking into public crawlable catalogs
- **Test Criteria**:
  - [ ] Authorized manual peer retrieves restricted-tier scan datasets while an unpeered/lower-tier node is denied
  - [ ] Private-tier datasets never appear in open crawl responses

### Scan Data Artifact Exchange & nweb Integration
- **Stability**: planned
- **Description**: Signed, content-addressed exchange of diverse scan artifacts (HTTP traces, endpoint graphs, fingerprints, findings, and `nweb` nmap/masscan datasets) with pre-share sanitization.
- **Dependencies**: Hybrid libp2p Node Discovery & Crawling, Raw-Byte Request/Response History & PostgreSQL-Compatible Store
- **Properties**:
  - Defines versioned, content-addressed envelopes for HTTP traces, asset/endpoint graphs, fingerprints, findings, and `nweb` scan records with cryptographic provenance
  - Provides explicit redaction/sanitization pipelines (cookies, auth headers, private secrets) required before publishing local proxy data
  - Imports and indexes `nweb` scan collections into the node's queryable store and serves verified chunks to peers
- **Test Criteria**:
  - [ ] Node sanitizes, signs, and publishes a scan artifact bundle; a peer retrieves and verifies integrity and provenance
  - [ ] Tampered artifacts fail verification and are rejected
  - [ ] Sample `nweb` scan dataset imports cleanly and is queryable across local and peered nodes

### Ethereum Reputation & Scan Token Integration
- **Stability**: planned
- **Description**: Decentralized incentive and reputation layer tying node contributions and peer trust signals to Ethereum identities/attestations and `scantoken` (GST) accounting.
- **Dependencies**: Scan Data Artifact Exchange & nweb Integration, Manual Peering & Tiered Access Control
- **Properties**:
  - Binds optional Ethereum wallet/key identities to Spidertron node peer IDs via verifiable cross-signatures
  - Tracks contribution/reputation signals and supports `scantoken` settlement or credit accounting for scan data requests and validation
  - Degrades gracefully when offline or running in local-only / trusted-squad mode without requiring on-chain transactions for basic local use
- **Test Criteria**:
  - [ ] Node generates and verifies a cryptographic binding between its `libp2p` peer ID and an Ethereum address
  - [ ] Testnet/local-chain integration verifies reputation and `scantoken` balance/accounting flows without blocking local proxy operation
