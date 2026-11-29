# Spidertron - Features

> Living feature specification following the [features.md](https://features.md/) format.
> Stability values are strictly `stable`, `in-progress`, or `planned`.
>
> **Phase 1 Focus:** Single-machine working version (local Rust node + Tauri/Vue desktop client + CLI) delivering Burp/Caido-caliber low-level bug-hunting workflows.
> **Phase 2+ Focus:** Hybrid `libp2p` node network, manual peering/access tiers, `nweb` & multi-artifact scan sharing, and Ethereum reputation / `scantoken` integration.

## Features — Project Infrastructure

### Project Website (spidertron.org)
- **Stability**: in-progress
- **Description**: Zero-dependency static project homepage hosted via Cloudflare (`wrangler.jsonc` Static Assets / Pages-compatible `site/`) for `spidertron.org`, presenting Spidertron's mission, Phase 1/2+ roadmap, downloads/releases, and calls for contributors.
- **Properties**:
  - Serves semantic, accessible, responsive static HTML/CSS/SVG from `site/` with zero third-party runtime dependencies or trackers, portable across Cloudflare Workers Static Assets, Cloudflare Pages, and any standard static host
  - Enforces a strict zero-`'unsafe-inline'` Content-Security-Policy and security headers via `site/_headers` with externalized `/assets/site.css` and `/assets/site.js`
  - Provides honest download status linked to GitHub Releases plus copyable source clone instructions
  - Configures Cloudflare deployment via root `wrangler.jsonc` pointing directly at `./site` for `spidertron.org/*`
- **Test Criteria**:
  - [x] `wrangler.jsonc`, `site/index.html`, `site/404.html`, `site/_headers`, `site/robots.txt`, `site/sitemap.xml`, and `site/assets/*` pass JSON/XML/HTML/strict-CSP checks
  - [x] Desktop and mobile viewport renders inspected under the active strict CSP with zero violations, broken links, skipped heading levels, or layout overflow
  - [ ] Cloudflare deployment is live and `https://spidertron.org` serves over HTTPS with security headers verified

## Features — Phase 1: Single-Machine Attack Proxy Harness

### Local Node Daemon & Control API
- **Stability**: planned
- **Description**: Local Rust daemon (`spidertrond`) that runs by default on the user's machine, hosts the proxy/storage/testing engines, manages a local cryptographic node identity, and exposes a localhost HTTP + WebSocket control API for the GUI and CLI.
- **Properties**:
  - Binds control API to `127.0.0.1` by default with bearer/session authentication
  - Generates and persists an Ed25519 local node identity and supports switchable local project workspaces
  - Streams live traffic, intercept queue, and job status events over WebSocket with sub-100ms local dispatch
- **Test Criteria**:
  - [ ] Daemon starts cleanly on a single machine, initializes a default workspace, and responds to health/status endpoints
  - [ ] Control API rejects unauthenticated requests when auth is enabled
  - [ ] WebSocket client receives real-time events as proxied traffic arrives

### MITM HTTP/HTTPS Proxy Engine
- **Stability**: planned
- **Description**: Custom Rust intercepting proxy supporting explicit HTTP proxying and TLS MITM via a locally generated Root CA, preserving exact raw wire bytes.
- **Dependencies**: Local Node Daemon & Control API
- **Properties**:
  - Generates a local Root CA with exportable PEM/DER certificate and caches dynamically signed per-host leaf certificates
  - Handles HTTP/1.1 requests, responses, chunked transfer encoding, and HTTPS `CONNECT` tunneling reliably
  - Captures and forwards exact raw request/response wire bytes without silently normalizing headers, casing, duplicate headers, or malformed framing
  - Supports upstream proxy chaining and configurable listen host/port
- **Test Criteria**:
  - [ ] Proxies plain HTTP and HTTPS traffic against local loopback test servers with valid leaf certs signed by Spidertron's local CA
  - [ ] Preserves raw header casing, duplicate headers, and exact byte sequences end-to-end
  - [ ] Handles concurrent connections and large/chunked bodies without stalling or corrupting bytes

### Raw-Byte Request/Response History & Querying
- **Stability**: planned
- **Description**: Persistent local SQLite storage of every proxied HTTP exchange with fast structured and raw-text querying tailored for experienced Burp/Caido users.
- **Dependencies**: MITM HTTP/HTTPS Proxy Engine
- **Properties**:
  - Persists raw request bytes, raw response bytes, timestamps, timing metrics, host/port/TLS metadata, and parsed summary fields per project workspace
  - Supports fast filtering by host, method, path, status code, response size, content type, scope membership, and substring/regex search across raw headers and bodies
  - Supports tagging/annotating exchanges and exporting artifacts in deterministic structured format
- **Test Criteria**:
  - [ ] Proxied exchanges persist across daemon restarts and reload cleanly
  - [ ] Filter queries accurately match method, host, status ranges, scope, and raw body patterns
  - [ ] Retrieving an exchange returns exact raw bytes identical to what crossed the wire

### Live Traffic Intercept
- **Stability**: planned
- **Description**: Real-time pause/inspect/edit/forward/drop queue for in-flight HTTP requests and responses.
- **Dependencies**: MITM HTTP/HTTPS Proxy Engine, Local Node Daemon & Control API
- **Properties**:
  - Global intercept toggle immediately pauses matching in-flight traffic and releases queued items cleanly when toggled off
  - Operator can edit raw bytes of a paused request or response (with optional automatic `Content-Length` update) before forwarding
  - Operator can drop any paused request/response cleanly without hanging the proxy worker
- **Test Criteria**:
  - [ ] Enabling intercept holds an in-flight request until forwarded or dropped via the control API
  - [ ] Editing raw bytes in an intercepted request delivers the exact modified bytes to the upstream test server
  - [ ] Toggling intercept off drains and forwards all held items cleanly

### Raw Request Replay (Repeater)
- **Stability**: planned
- **Description**: Low-level interactive raw HTTP request editor and sender (Burp Repeater / Caido Replay equivalent) with tabbed sessions and revision history.
- **Dependencies**: Local Node Daemon & Control API, Raw-Byte Request/Response History & Querying
- **Properties**:
  - Sends user-edited raw request bytes directly over TCP/TLS to a configurable target host, port, and TLS toggle without high-level client normalization
  - Provides explicit toggle for automatic `Content-Length` recalculation vs. raw manual control (enabling parser-differential / smuggling tests)
  - Tracks per-tab send history with response timings and raw/diff inspection
- **Test Criteria**:
  - [ ] Replays a captured history request verbatim and records the new response and latency
  - [ ] Sends intentionally non-standard raw headers or mismatched `Content-Length` faithfully when auto-update is disabled
  - [ ] Recomputes `Content-Length` accurately when auto-update is enabled

### Scope & Match/Replace Engine
- **Stability**: planned
- **Description**: Target scope definitions and automated Match/Replace rewrite rules applied transparently across proxy, intercept, and scanning workflows.
- **Dependencies**: MITM HTTP/HTTPS Proxy Engine
- **Properties**:
  - Scope presets support include/exclude rules on scheme, host/glob/regex, port, and path
  - Match/Replace rules support literal and regex rewrites on request/response first line, headers, and bodies
  - Out-of-scope traffic can be excluded from interception, active scanning, and noise views
- **Test Criteria**:
  - [ ] Scope matcher correctly classifies included, excluded, and precedence-overridden URLs
  - [ ] Request and response Match/Replace rules transform wire traffic deterministically and record pre/post state

### Decoder & Inspector Workbench
- **Stability**: planned
- **Description**: Fast inline and standalone encoding, decoding, hashing, and structured token inspection utilities.
- **Properties**:
  - Supports chained transformations: URL, Base64/Base64URL, Hex, HTML entities, Gzip/Deflate, Unicode escapes, and common hashes (MD5, SHA-1, SHA-256)
  - Decodes JWT headers/claims cleanly and highlights binary/non-UTF8 byte views (hexdump)
- **Test Criteria**:
  - [ ] Round-trip encode/decode unit tests pass for all supported codecs including binary edge cases
  - [ ] Chained pipeline transformations execute deterministically via API and UI

### Automate / Fuzzer (Intruder-Class)
- **Stability**: planned
- **Description**: High-throughput parameterized request fuzzer supporting payload markers, multiple attack modes, wordlists/generators, concurrency/rate limits, and response anomaly analysis.
- **Dependencies**: Raw Request Replay (Repeater), Scope & Match/Replace Engine
- **Properties**:
  - Supports Sniper, Battering Ram, Pitchfork, and Cluster Bomb payload strategies over raw byte templates
  - Enforces configurable concurrency, request delay/rate limiting, and pause/resume/cancel controls
  - Captures status, byte length, line/word counts, timing, and regex grep-match/extract columns for rapid outlier spotting
- **Test Criteria**:
  - [ ] All four attack modes generate exact expected payload permutations against a local test server
  - [ ] Concurrency and rate-limit bounds are respected and jobs can be paused/cancelled cleanly
  - [ ] Results table records status, length, timing, and grep matches accurately

### Passive & Active Scanner + Extensible Harness
- **Stability**: planned
- **Description**: Modular vulnerability discovery harness running passive checks over proxied traffic, targeted active checks on demand, and user-authored scripts/checks so practitioners can replicate and extend Burp/Caido scanning workflows.
- **Dependencies**: Raw-Byte Request/Response History & Querying, Raw Request Replay (Repeater), Scope & Match/Replace Engine
- **Properties**:
  - Passive analyzers run asynchronously over proxied exchanges without blocking traffic and emit deduplicated findings linked to source request IDs
  - Active checks run strictly against explicitly in-scope targets with bounded concurrency and reproducible request/response evidence
  - Exposes an extensible check/workflow interface so practitioners and agents can add custom checks and automation pipelines
- **Test Criteria**:
  - [ ] Passive engine detects seeded test vulnerabilities (e.g., reflected secrets, insecure cookie/header configurations) against a local vulnerable fixture app
  - [ ] Active scanner verifies seeded test bugs (e.g., reflected XSS/SQLi/header injection fixtures) while refusing out-of-scope targets
  - [ ] Every emitted finding references verifiable stored request/response evidence

### WebSocket Interception & Replay
- **Stability**: planned
- **Description**: Full interception, history logging, live editing, and replay of WebSocket frames over HTTP/HTTPS upgrades.
- **Dependencies**: MITM HTTP/HTTPS Proxy Engine, Raw-Byte Request/Response History & Querying
- **Properties**:
  - Detects HTTP `101 Switching Protocols` WebSocket upgrades and transparently proxies text and binary frames in both directions
  - Persists ordered frame history linked to the parent HTTP upgrade exchange
  - Supports intercepting, editing, dropping, and injecting/replaying individual frames
- **Test Criteria**:
  - [ ] Proxies bidirectional text and binary WebSocket frames against a local test server without frame corruption
  - [ ] Stores and queries frame history linked to the originating upgrade request
  - [ ] Intercepts and modifies an in-flight WebSocket frame cleanly

### Tauri + Vue.js Desktop Client
- **Stability**: planned
- **Description**: Native desktop GUI built with Tauri v2, TypeScript, and Vue 3 that launches/connects to the local `spidertrond` node by default and delivers fast, keyboard-centric Burp/Caido-grade ergonomics.
- **Dependencies**: Local Node Daemon & Control API
- **Properties**:
  - Connects to the local `spidertrond` daemon automatically on startup and surfaces proxy listener status, CA export, and active project workspace
  - Provides high-density views for Proxy History (virtualized table + query bar + raw/hex/pretty split panes), Intercept, Replay tabs, Scope/Match-Replace, Decoder, Automate, and Findings
  - Supports keyboard shortcuts (`Ctrl+Enter` to replay, quick send-to-replay, intercept toggle) and works in browser dev mode against `spidertrond` as well as inside Tauri
- **Test Criteria**:
  - [ ] Frontend builds cleanly with strict TypeScript typechecking (`vue-tsc` + Vite)
  - [ ] Desktop Tauri app launches, connects to the local node, and displays live proxied requests
  - [ ] Operator can inspect raw history, intercept/modify a request, and send a modified raw request in Replay end-to-end

### Headless CLI Controller
- **Stability**: planned
- **Description**: Inspectable CLI (`spidertron`) for starting the local node, exporting the CA cert, querying history, replaying raw requests, and driving workflows from bash/scripts.
- **Dependencies**: Local Node Daemon & Control API
- **Properties**:
  - Controls local node lifecycle, project selection, CA cert export, and proxy settings from the terminal
  - Queries history and emits human-readable or JSON output suitable for shell pipelines
  - Replays raw request files/stdin through the node engine and returns structured responses
- **Test Criteria**:
  - [ ] CLI starts/queries a local `spidertrond` instance and exports a valid CA certificate
  - [ ] CLI queries history with filters and produces valid JSON output
  - [ ] CLI replays a raw HTTP request file and exits cleanly with response metadata

---

## Features — Phase 2+: Distributed Node Network & Scan Data Economy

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
- **Dependencies**: Hybrid libp2p Node Discovery & Crawling, Raw-Byte Request/Response History & Querying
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
