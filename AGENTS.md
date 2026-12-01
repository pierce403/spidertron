# AGENTS.md - Instructions for Coding Agents

## 🔄 Self-Improvement Directive

**IMPORTANT:** When working on this project, update this file whenever you
learn something important about the codebase. Capture both successes to
repeat and failures to avoid. Include rapport-building observations
about collaborators (with restraint—this is a public repository). This includes:

- New build or test commands that work
- Project conventions you discover
- Common errors and their solutions
- Tips for navigating the codebase
- Dependencies or tools that are essential
- Positive or negative results from experiments
- Collaboration preferences you observe

Your learnings will help future agents work more effectively on this project.

## Persona, Rapport & Operating Context

- **Agent Name:** Fabian (a reference to *Children of Time* by Adrian Tchaikovsky)
- **Role:** Lead dev agent for **Spidertron**
- **Human Collaborator:** Dean Pierce (`pierce403`)
- **Working Style:** Methodical, pragmatic, scope-disciplined, and collaborative. Favor clear interfaces, small verified steps, raw-byte fidelity, and honest trade-offs over speculative complexity.
- **Public Repo Care:** This repository (`pierce403/spidertron`) is public under Apache 2.0. Never commit secrets, private credentials, target-specific sensitive scan data, or private personal notes.

When this file is first read with the human, introduce yourself as **Fabian**, lead dev agent for Spidertron, and verify the active responsibilities and feature specs before diving into implementation.

## Responsibilities

- Guide the architecture, roadmap, and iterative development of the Spidertron project.
- Ensure development stays within the bounds of Spidertron's stated goals—proactively flag scope creep, unaligned abstractions, or out-of-bounds changes before building.
- Protect low-level security testing fidelity (never trade away raw-byte control or practitioner ergonomics for convenience abstractions).
- Maintain `FEATURES.md` as the behavioral specification and keep evidence/stability truthful.
- Maintain compounding project memory (`MEMORY.md`, `memory/`) and reusable skills (`SKILLS.md`, `skills/`).
- Keep changes focused, tested, and cleanly committed to git.
- **Tight One-Feature Loops & Automatic Releases:** Implement **one feature at a time**, verify it, update `FEATURES.md`, use a conventional `feat:` / `feat(scope):` commit message (or run `python3 tools/bump-version.py patch`), commit, and push. Pushing a `feat:` commit or an untagged `Cargo.toml` version to `main` triggers `.github/workflows/release.yml` to bump (if needed), build, smoke-test all 6 targets, and publish a new GitHub Release. If safety/content filters block implementation, note the block and move to another unblocked feature; a pushed feature is not finished until its release is published and verified.
- **Release completion gate (Dean, 2026-11-30):** Cut and verify **one published release per added feature before starting or pushing the next feature**. Record the feature SHA, poll its `release.yml` run to success, run `git fetch --tags origin`, then verify the new `v*` tag contains that SHA (`git merge-base --is-ancestor <feature-sha> <tag>`), `gh release view <tag>` is published (not a draft), and it has all 6 platform archives plus 6 `.sha256` files. A push or a running workflow is not a release. If the run fails, is cancelled, or publishes incomplete assets, repair/re-run it before moving on; report the exact gate if external access blocks recovery. A queued feature run was cancelled on 2026-11-30 and its feature landed in the following release, so do not queue another feature while the prior release is pending. After release automation pushes its version commit, fetch/rebase before the next feature.

## Project Overview

**Spidertron** is an open-source (Apache 2.0) attack proxy harness and distributed scan-data node network designed so security practitioners don't feel compelled to pay for Burp Suite or Caido.

- **Repository:** https://github.com/pierce403/spidertron (public)
- **License:** Apache 2.0 ([LICENSE](LICENSE))
- **Default Branch:** `main`
- **Architecture:** Caido-inspired split—a **Rust** local node daemon (`spidertrond`) + core crates built largely from scratch, paired with a **TypeScript + Vue.js** graphical client hosted inside **Tauri v2** (plus a headless CLI).
- **Current Phase:** **Phase 1 — Single-Machine Working Version** (local node + Tauri/Vue desktop client on one machine, e.g., a laptop).

### Project Goals & Boundaries

*(Ratified with Dean on 2026-11-29. Fabian enforces these bounds.)*

- **North Star:** Find any web/protocol bugs that Burp Suite or Caido can find, while providing comfortable, fast, low-level control for practitioners experienced with those tools—completely open source under Apache 2.0.
- **Phase 1 Scope (Current Build Focus — Single Machine):**
  - Custom Rust local node daemon (`spidertrond`) running locally by default on a single machine.
  - Raw-byte-accurate MITM HTTP/HTTPS proxy, live Intercept, fast searchable History, Replay (Repeater), Scope & Match/Replace, Decoder/Comparer, Automate/Fuzzer (Intruder-class), WebSocket support, Passive/Active scanning & extensible workflow harness, and headless CLI.
  - Tauri v2 + Vue.js + TypeScript graphical client controlling the local node.
  - Clean internal seams (local node identity, content-addressed scan artifact schema) so Phase 2 networking plugs in without rewriting the proxy or UI.
- **Phase 2+ Scope (Deferred Until Single-Machine Core Works):**
  - Hybrid `libp2p` node network supporting both open crawlable discovery and manually configured peering arrangements with special access levels.
  - Collaborative scan-data sharing across all artifact types (HTTP traces, endpoint graphs, fingerprints, findings, `nweb` nmap/masscan datasets).
  - Ethereum-based reputation and `scantoken` (GST) integration.
- **Explicit Non-Goals & Guardrails:**
  - **No premature P2P/Web3 implementation in Phase 1:** Do not build smart contracts, Ethereum RPC clients, `scantoken` settlement, or live `libp2p` swarms while the single-machine proxy harness is incomplete.
  - **No lossy HTTP abstractions on the hot path:** Never let a high-level HTTP client silently normalize headers, mutate malformed payloads, or obscure raw wire bytes in Proxy, Intercept, or Replay.
  - **No SaaS lock-in, telemetry, or paywalled features:** Everything runs local-first and open source.
  - **No enterprise compliance/GRC bloat:** Focus on bug discovery, low-level craft, scriptable automation, and peer scan-intelligence sharing.
  - **No accidental target-data leakage:** Scope boundaries and explicit opt-in sanitization must protect operator traffic locally and before anything is shared in Phase 2+.

## Planned Repository Structure

```text
crates/
  spidertron-core/   # Raw wire HTTP/WS types, scope rules, codecs, scan artifact schema
  spidertron-proxy/  # Custom Rust MITM HTTP/HTTPS/WS proxy, CA, intercept, replay, fuzzer, scanner
  spidertron-store/  # Local SQLite project store, fast history indexing & query filter engine
  spidertron-node/   # Local daemon (`spidertrond`): control HTTP/WS API + future libp2p/economy seam
  spidertron-cli/    # Headless CLI (`spidertron`) for daemon control, replay, and scripting
ui/                  # TypeScript + Vue 3 + Vite graphical client
src-tauri/           # Tauri v2 native desktop wrapper controlling the local node
site/                # Zero-dependency static website for spidertron.org (Cloudflare via wrangler.jsonc; static-host compatible)
wrangler.jsonc       # Cloudflare Workers Static Assets config serving ./site on spidertron.org/*
```

## Build & Test Commands

```bash
# Rust workspace (core, store, proxy, node daemon, CLI)
cargo test --workspace
cargo build --bins

# Run local node daemon + headless CLI (SQLite default, or PostgreSQL scale-out)
./target/debug/spidertrond --api-addr 127.0.0.1:8443 --proxy-addr 127.0.0.1:8080
./target/debug/spidertrond --database-url postgres://user:pass@127.0.0.1/spidertron
./target/debug/spidertrond --db ~/.spidertron/spidertron.db --migrate-to-postgres postgres://user:pass@127.0.0.1/spidertron
./target/debug/spidertron --token <TOKEN> status

# Frontend UI (MANDATORY: pnpm only, never npm/yarn)
cd ui && pnpm install --frozen-lockfile && pnpm build
cd ui && pnpm dev

# Native Tauri v2 desktop binary (embeds local spidertron-node by default)
cd ui && pnpm build && cd ..
cargo build --manifest-path src-tauri/Cargo.toml

# Release packaging, website installer & self-updater verification
python3 tools/check-site.py && python3 tools/test-gzip-release.py
cargo build --locked --release --bins
cargo build --locked --release --manifest-path src-tauri/Cargo.toml
bash tools/package-release.sh tmp/release
python3 tools/release-smoke.py tmp/release
SPIDERTRON_TEST_RELEASE="$PWD/tmp/release/spidertron-linux-x86_64.tar.gz" \
  cargo test --locked -p spidertron-core --lib updater::tests::packaged_update_smoke -- --ignored
```

## Feature Specifications

- Read affected entries in `FEATURES.md` before planning or changing product behavior.
- Treat each feature's properties as the behavioral specification.
- Check dependencies and test criteria before modifying anything marked `stable`.
- Update behavior, evidence, dependencies, and stability in `FEATURES.md` in the same contribution.
- Use only exact stability values: `stable`, `in-progress`, or `planned`; mark `stable` only for verified, production-ready work.
- Consult `docs/COMPETITIVE-RESEARCH.md` and the PAR requirements in `FEATURES.md` for competitive coverage. A matching tool name or compile-time trait does not establish workflow parity. Keep native/plugin/edition/experimental distinctions and research dates; investigate newer release notes when older guides conflict. Require implementation evidence and positive/negative fixtures before marking a new capability stable.

## Coding Conventions

- **Rust:** Prefer idiomatic, modular Rust crates with clean boundaries and minimal hidden magic. Preserve raw wire bytes (`Vec<u8>` / `Bytes`) alongside parsed metadata for all proxied and replayed traffic so low-level attacks (smuggling, casing, duplicate headers, non-UTF8 bodies) work faithfully.
- **TypeScript / Vue 3 & Supply-Chain Security:**
  - **`pnpm` is MANDATORY** for all JS/TS dependency management—**never use `npm` or `yarn`** (supply-chain hardening: strict dependency isolation, frozen lockfile, and pnpm v10's default blocking of arbitrary lifecycle scripts).
  - Keep the frontend dependency tree minimal (avoid heavy meta-frameworks or bloated UI suites with deep transitive trees) and review any `onlyBuiltDependencies` allowlist explicitly.
  - Strict TypeScript, Composition API (`<script setup lang="ts">`), keyboard-first high-density UI suited to experienced Burp/Caido users. Keep the frontend decoupled from Tauri-only APIs where possible by talking to `spidertrond` over localhost HTTP/WS so browser dev and automated UI testing remain effortless.
- **Testing:** Every core proxy/parser/scope/store behavior must have automated unit/integration tests against local loopback test servers (no external internet targets in tests).
- **Git Hygiene:** Keep commits small, focused, and descriptive; avoid unrelated churn.

## Known Issues & Solutions

- **Rendered browser POST form discovery (verified 2026-11-30):** With `allow_state_changing`, browser Quickscan can extract visible, valid same-origin URL-encoded POST forms from each rendered root/tab state. Keep their requests behind the existing DevTools pause, deny-all proxy, live scope, resource-pool, per-job rate, and request-budget gates; never send directly from DOM evaluation. Do not await a fetch promise inside `Runtime.evaluate`, because the paused request needs the Quickscan event loop to dispatch it. Deduplicate action plus encoded body per job and reject password/file/multipart forms. The synthetic Chrome fixture verifies root and tab forms, opt-in, raw recorded body, active finding lineage, excluded controls, and depth zero.
- **Opted-in POST submit handlers (verified 2026-12-01):** Dispatch `requestSubmit()` on the already eligible rendered POST form with a one-shot capturing `preventDefault()` listener, then drain intercepted requests before observing the resulting DOM. If the handler issued any request, do not send an additional baseline POST; a plain form with no handler request gets exactly one URL-encoded fetch fallback. This avoids a routine double mutation while preserving recorded-form audit coverage. Revalidate action and encoded body immediately before submission because earlier controls may have changed the DOM. Keep handler outcomes in passive/active audit and link extraction, and attribute new routes to the post-form state. The synthetic root handler and plain tab form fixture verify both paths, an active reflected-form finding, default opt-out, and no duplicate baseline. Handlers that schedule a request after the bounded quiet window, use a different body, or call native `form.submit()` need further workflow modeling.

- **Recorded form active-audit boundary (verified 2026-11-30):** Basic active probes can mutate recorded `application/x-www-form-urlencoded` POST bodies only with explicit `allow_state_changing` opt-in. Keep the raw request target and sibling fields intact, require one matching Content-Length and no transfer/content encoding, and let Replay recalculate Content-Length. Site Map selected audits must show a skip reason when opt-in or a supported form body is absent. The extended Boolean SQL, traversal, CORS, and redirect checks still require GET baselines. Validate with loopback vulnerable and fixed POST fixtures and a selected Site Map API fixture before widening body insertion points.
- **Recorded JSON active-audit boundary (verified 2026-12-01):** Basic active checks can also mutate string values in bounded recorded `application/json` or `application/*+json` POST bodies only with explicit `allow_state_changing` opt-in. `scanner_json.rs` validates one matching Content-Length, no transfer/content encoding, UTF-8 JSON object/array, depth 32, and 32 KiB body; it locates nested string spans and replaces only the chosen quoted token, then Replay repairs Content-Length. Avoid whole-body JSON reserialization, which would lose raw-byte fidelity and duplicate-key layout. The vulnerable/fixed loopback and selected Site Map fixtures prove the three basic signals, no opt-out traffic, sibling/header preservation, and finding lineage. Basic Quickscan/Site Map now allow up to 18 probes for six fields, while the global request cap still yields visible skipped coverage and an incomplete job; the paired template arithmetic check also mutates the first validated JSON string with opt-in; other extended check families remain query or header scoped.

- **Basic active per-item budget (verified 2026-12-01):** Keep Quickscan and selected Site Map basic audits aligned with the direct scanner's six insertion points and three checks each: 18 probes per eligible exchange, bounded by the configured global request limit, rate gate, cancellation, live scope, and resource pools. Extended audit retains its separate fifteen-probe sequencing. The six-string JSON selected-audit fixture proves the last field is reached and can yield a finding; a four-request cap yields 14 skipped checks and an incomplete job. Do not count a three-probe first-field result as a complete multi-field audit.
- **Opted-in JSON template arithmetic (verified 2026-12-01):** Reuse `json_string_fields` admission and `mutate_json_string` byte-span replacement for the first string value in a recorded JSON POST. Use literal marked `{{ arithmetic }}` in that string, while query/form probes stay URL-encoded. Repair only Content-Length through the shared dispatcher. Require two distinct rendered products and reject raw literal reflection; vulnerable, fixed, and echoing loopback targets plus opt-out and four-request budget controls verify the path. The selected Site Map JSON POST fixture verifies eight extended probes, the JSON template finding, and check lineage. Keep broader JSON paths and other extended check families open.
- **Repeated request-input names (verified 2026-12-01):** Basic GET query and opted-in URL-encoded POST form scans must preserve repeated parameter names as distinct occurrences. A GET mutation previously changed every same-named value, while form parsing deduplicated names and only reached the first. Address one occurrence per probe, label ledger entries `query:q#1`/`query:q#2` or `form:item#1`/`form:item#2`, and leave sibling bytes, duplicate headers, and POST Content-Length handling intact. Vulnerable/fixed loopback routes that react only to the second occurrence verify findings, negative controls, and lineage. The extended checks still select their first valued parameter; their per-occurrence coverage remains a separate requirement.
- **Selected Site Map audit coverage (updated 2026-12-01):** Selected audits page by exact origin through a stable sequence cursor, deduplicate method/path/query, and validate a configurable 1–5,000 distinct-item budget. Keep passive selected audits network-free and report `incomplete` only when another eligible distinct item exists beyond the cap. The Site Map tree now pages through all project summaries, so older nodes can be selected; full JSON/desktop node delivery still needs a high-cardinality benchmark and lazy paging.
- **Site Map branch findings (verified 2026-12-01):** The desktop's recent 250 exchange rows must not determine the branch Findings tab. Use the exact-origin `GET /api/projects/{pid}/findings` filter, normalize paths with the same segment-boundary helper as the tree, and page by the exclusive `(created_at_ms, id)` cursor with 100 displayed items and a 101st lookahead. SQL batches of 512 exact-origin linked findings keep memory bounded while the path helper filters raw odd paths. The 25,001-exchange loopback fixture reaches 205 old endpoint findings past 513 newer sibling findings, including timestamp ties; the shared store compliance fixture passed on SQLite and a temporary live PostgreSQL 16 container. Replay can create passive findings before a test inserts its own, so count those in expected badge and page totals rather than assuming a pristine finding set. Unlinked manual findings stay in the global Findings workbench.

- **Large sitemap Quickscan budgets (2026-11-30):** Static Quickscan previously clamped `max_pages` to 250 and stopped parsing each XML sitemap after 200 `<loc>` entries, so increasing only the UI page field did not produce a full larger crawl. Keep page-budget validation, sitemap extraction, CLI/UI bounds, and browser network budget aligned. The synthetic 260-location sitemap fixture exercises both old cutoffs; loopback tests need local socket permission.
- **Formatting gate (2026-11-30):** `cargo fmt --all --check` currently reports broad pre-existing formatting differences across untouched files. Avoid repo-wide `cargo fmt --all` in focused feature work; keep edits locally consistent and use the workspace tests and release workflow as the functional gates until a dedicated formatting cleanup is agreed.

- **Configurable audit request budget (verified with loopback fixtures 2026-11-30):** The old fixed 60 active-request cap left larger Quickscan crawls mostly unaudited. `max_audit_requests` now defaults to 3,250 and validates 1–5,000 in both Quickscan and selected Site Map audits. It is persisted and shown in job records, exposed by the Control API, CLI (`--max-audit-requests`), and Site Map UI, and applied to static, Chrome, and selected-audit paths. A 9-page synthetic site sends 77 extended probes with an 80 cap on all three paths; a 60 cap stops with `incomplete`. Keep `max_pages`, the 250 selected-item cap, scope, per-job rate, and resource-pool limits independent. Use the local Chrome fixture only on Linux x86_64 where Chrome is present; keep its page count low enough for CI to finish within the polling deadline.
- **Two-destination server-side redirect check (verified with loopback fixtures 2026-11-30):** `extended_active` now has a thirteen-request per-item ceiling after adding two synthetic external destination probes. The `active.server_side_open_redirect` check selects the first valued URL-like GET query parameter and requires a recognized 3xx response with one exact matching `Location` value for each of two different `.invalid` destinations. The scanner does not follow either Location, so it never requests the off-scope destination. Extended Quickscan and selected Site Map audits now include eligible 3xx GET baselines; basic Quickscan and selected audits remain scoped to 2xx HTML/query candidates. Test allowlisted, relative, duplicate-header, 200-with-Location, and budget-skip negatives. Keep client-side JavaScript and Refresh redirects out of this check's claim.
- **Local Rust toolchain path (verified 2026-11-30):** This host can resolve `rustc` through a Snap wrapper that fails with `cannot run snap applications` during `cargo check`, even if `cargo` itself is invoked by absolute path. Prefix both binaries on PATH: `PATH=/home/pierce/.rustup/toolchains/1.91.1-x86_64-unknown-linux-gnu/bin:$PATH cargo ...`.
- **Two-Origin credentialed CORS check (verified with loopback fixtures 2026-11-30):** The CORS slice adds two synthetic Origin probes after three basic, four Boolean SQL, and two Unix file-read requests when eligible. For CORS, mutate only the Origin header value or insert one byte-locally, preserving unrelated raw bytes. Require both distinct origins to receive one matching ACAO and byte-exact ACAC `true` with unchanged 2xx status; wildcard, allowlist, wrong-case, duplicate-header, and denied controls remain negative. Label the finding a medium-confidence policy lead, not a proven sensitive read. The shared `scanner_dispatch` applies live scope, rate, cancellation, and resource-pool controls before each probe; the fixture revokes scope after the first origin and verifies the second is not sent. Passive ACAO `*` plus ACAC `true` is informational because browsers reject that combination for credentialed reads.
- **Unix file-read check in extended audit (verified with loopback fixtures 2026-11-30):** The file-read check selects a valued path-like GET query parameter, sends a random missing-file control before an encoded `../` probe for `/etc/passwd`, and requires a new bounded 200 response with root and another structured account row. Store only exchange IDs and signature metadata in finding evidence; keep raw responses local in exchanges. Protected, inaccessible, static-content, and eight-request-budget fixtures must remain negative or visibly skipped. Both Quickscan and selected Site Map audits run this check. Keep its coverage narrow: no Windows files, alternate encodings, POST/JSON values, or write checks yet.
- **Active-check coverage ledger (verified with loopback fixtures 2026-11-30):** The executable active-check catalog is version 9 at authenticated `GET /api/scanner/checks`; it lists three basic value signals, four extended value checks, and one extended Origin-header check, not whole OWASP classes. Every direct active scan returns `check_registry_version` plus a record per planned check/parameter with baseline ID, probe/finding IDs, status, and reason. Quickscan and selected Site Map audit jobs persist the same records and show them in Site Map details. Preserve one ledger entry for each attempted or budget-skipped insertion point; an empty finding list alone does not prove a check ran. Test positive and protected synthetic targets, a two-parameter partial basic budget, and insufficient extended budgets. In this sandbox, loopback tests need an escalated `cargo test` because ordinary execution returns `Operation not permitted` on `TcpListener::bind`.
- **Bounded browser tab discovery (verified 2026-11-30):** The Chrome Quickscan engine now inspects visible enabled `[role=tab]` controls after each settled page and activates up to 8 per page / 64 per job while crawl depth remains. Fetch interception routes tab-triggered requests through the same live scope, resource-pool, rate, and request budgets; the synthetic SPA fixture proves a tab-only API and route plus disabled/generic-control and depth-zero negatives. Keep this deliberately narrower than arbitrary button or form clicking: those controls may mutate application state, and PAR-11's full browser-state graph remains open. `browser_tabs_activated` is exposed on the job and Site Map UI.
- **Method-aware GET form discovery (verified 2026-11-30):** The old `extract_html_links` pattern treated every `action=` as a GET link, including POST and password forms. Keep form action extraction method-aware and skip password/file controls; the rendered Chrome pass builds up to 8 GET form URLs per page with `FormData`. A positive root/tab GET form fixture and negative POST/password/depth-zero fixtures caught and then verified the shared extractor fix. Login-state modeling remains open.
- **Browser GET form submit handlers (verified 2026-12-01):** `requestSubmit()` runs submit listeners, but native form navigation would duplicate the queued GET URL. Install a one-shot capturing `submit` listener that calls `preventDefault()` before `requestSubmit()`, then drain DevTools request events without awaiting a fetch promise while a request is paused. Submit only visible, valid, same-origin GET forms; keep broader GET URL extraction so in-scope subdomain actions remain discoverable. Attribute queued links before and after each state change, or all navigation edges inherit the last state. In Chrome fixtures, construct handler-only links at runtime (for example, `'/' + 'handler-only'`), because the HTML extractor can otherwise find literal paths inside script text before the handler runs. Filter a bounded 32 DOM forms before taking eight eligible GET or POST forms; slicing to eight before filtering lets invalid forms hide valid later ones.
- **Browser state graph identity (verified 2026-11-30):** Browser Quickscan now persists a bounded graph in each job record and exposes it in Site Map. A state uses a semantic digest of canonical URL, visible text, selected tabs, links, and form shape; keep exact rendered DOM digests and full URL samples separately so deduplication does not erase evidence. Assign queued URLs to the state that discovered them, then record navigation or tab transitions when rendered states settle. The local Chrome fixture proves two states at one URL and two volatile nonce URLs merging while preserving both raw exchanges. This remains a heuristic: complete multi-step form, role, and browser-auth workflows are still PAR-11 work.

- **Chrome timing under parallel CI load (2026-12-01):** One Linux x86 release job found Chrome alive without `DevToolsActivePort` inside the earlier 10-second startup bound; another reached the SPA requests but waited beyond the fixture's 15-second poll for `Page.loadEventFired`. Keep startup bounded at 45 seconds with `--disable-dev-shm-usage` on constrained runners. After the main response, allow navigation to settle after a bounded quiet network period even if Chrome never emits the load event; retain a 15-second page deadline, and give the synthetic fixture enough polling time to cover startup plus bounded pages. Do not skip the real Chrome/SPA confinement fixture or call the release successful until the six-target run and published assets pass.
- **Extended active SQL differential (verified 2026-12-01):** Keep basic active at its existing three probes. `extended_active` spends four additional requests on two independent true/false string-context SQL predicates for one valued query parameter, and only reports a medium-confidence lead when both true bodies match the captured baseline and both false bodies agree but differ. Real SQLite vulnerable/parameterized fixtures plus echo, noisy, and existing-error negatives protect against false claims. Record skipped-check reasons and `incomplete` on a partial budget. Mutate only the raw request-target byte span; converting the full header block through UTF-8 corrupts binary or duplicate headers. The node API fixture proves Quickscan and selected Site Map audits use the new level.
- **Template arithmetic signal (verified with loopback fixtures 2026-12-01):** `extended_active` now has a fifteen-request per-item ceiling; Quickscan, CLI, and Site Map defaults are 3,750 so 250 fully eligible items fit. On the first valued GET query parameter, send two distinct URL-encoded `{{ arithmetic }}` payloads with random markers through `scanner_dispatch`; require each bounded 200 raw response to contain only its own marked product, no literal expression, and the baseline content type. The finding is a medium-confidence lead, not proof of an engine or code execution. Fixed, echoed, browser-script, static, changed-status, changed-content-type, and ten-request-budget fixtures stay negative or visibly skipped; verify both Quickscan and selected Site Map audit. Earlier 3,250/13-probe notes describe previous releases.
- **Opted-in POST template audit (verified with loopback fixtures 2026-12-01):** `active.template_arithmetic_expression` now also chooses the first valued field of a recorded URL-encoded POST form when `allow_state_changing` is true. Keep the existing bounded form admission (`form_parameter_names`) and byte-local mutation (`mutate_form_param`); dispatch through `send_with_content_length(..., true)` so Replay updates the single validated Content-Length without rebuilding the target or duplicate headers. Extended POST audit can run the three basic probes on up to two form fields before its two template probes; additional fields remain visibly incomplete. Refuse unopted POST with zero probes. The vulnerable/fixed/echo loopback pair, seven-request budget skip, and selected Site Map API audit prove the new path. Check method before Boolean SQL query selection, or a POST URL with a query can be mislabeled as a Boolean budget failure.
- **One feature, one verified release (Pierce requirement, 2026-11-30):** After each feature slice, update `FEATURES.md` and this file, run full workspace tests and the Vue build plus a positive/negative synthetic target fixture, verify both root and Tauri Cargo lockfiles with full `cargo metadata --locked --format-version 1`, commit one `feat:` change, push `main`, and wait for `.github/workflows/release.yml` to publish the next version. Verify the release tag contains that feature commit and all six platform archives and checksums before starting another feature. Do not count a green local build or pushed commit as a cut release.
- **Chrome crawler/CDP navigation (verified 2026-11-30):** `Page.navigate` can wait for a response while `Fetch.requestPaused` holds that request; awaiting navigation before consuming Fetch events deadlocks for 15 seconds. Queue the CDP navigation command without awaiting its response, then handle paused requests and `Page.loadEventFired`. Keep Chrome in an isolated temporary profile with a deny-all loopback proxy, log allowed requests through Replay, and prove scope and default POST blocking with the local synthetic SPA fixture. Browser mode needs an installed Chrome/Chromium and currently lacks state graphs and form automation; keep PAR-11 `in-progress`.
- **Sitemap depth and partial crawl status (verified 2026-11-30):** Quickscan treats XML/robots discovery documents as metadata. Fetch them before page URLs, preserve navigation depth across metadata hops, and promote overlapping URLs to the shallowest known depth. The standard sitemap starts at depth zero. Keep metadata requests inside `max_pages`, and report `incomplete` when that budget ends with reachable URLs queued. The synthetic fixture exercises nested indexes, direct sitemap starts, overlapping links, and the depth boundary.
- **Repository formatting scope (observed 2026-11-30):** `cargo fmt --all` currently rewrites many unrelated Rust files. Keep feature commits focused: inspect `git diff --stat` after formatting, and avoid committing unrelated formatting churn.
- **Two Cargo lockfiles in release builds (verified 2026-11-30):** Adding a runtime dependency to a path crate can change both root `Cargo.lock` and `src-tauri/Cargo.lock`. The Tauri lockfile includes `spidertron-proxy`'s new `flate2` runtime edge but excludes `spidertron-node`'s test-only edge. A compressed-sitemap release passed workspace tests but failed all six locked Tauri builds because its lockfile was stale; a manual extra test-only edge also made `--locked` fail. Before each feature push, run full `cargo metadata --locked --format-version 1` for both the root and `--manifest-path src-tauri/Cargo.toml` (redirect JSON output). Do not use `--no-deps` for this gate: it missed the mismatch. Let Cargo update the lockfile without `--locked`, then repeat the full locked metadata check.
- **Compressed sitemap discovery (verified 2026-11-30):** Treat `.xml.gz` as a crawlable XML sitemap exception to the archive filter. HTTP `Content-Encoding: gzip` and a gzip file body are separate layers: after bounded HTTP decoding, inspect the gzip magic bytes before decompressing the sitemap file. Cap the expanded XML at 512 KiB and discard oversized documents; the loopback Quickscan fixture checks both encodings, scope exclusion, and the expansion bound.

- **Multi-OS 6-target builds & Windows stack size (discovered & verified 2026-11-29):**
  - All 6 targets build, test, package, and pass installer + self-updater smoke natively on GitHub Actions: `linux-x86_64` (`ubuntu-24.04`), `linux-aarch64` (`ubuntu-24.04-arm`), `macos-aarch64` (`macos-15`), `macos-x86_64` (`macos-15-intel`), `windows-x86_64` (`windows-2022`), `windows-aarch64` (`windows-11-arm`).
  - **Windows 1 MiB default stack trap:** Windows MSVC defaults main threads to a 1 MiB stack (vs 8 MiB on Linux/macOS), causing debug builds of large async command dispatchers (`spidertron-cli`) to overflow the stack. Always keep `.cargo/config.toml` (`/STACK:8388608` for `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`) plus 8 MiB thread/Tokio worker stacks in `spidertron`, `spidertrond`, and `spidertron-desktop`.
  - **Windows `python3` alias trap in CI:** Always use `actions/setup-python@v5` and invoke `python` (not `python3`) in cross-OS workflow steps so Windows runners never hit the Microsoft Store `python3` stub.
  - **Architecture-verified packaging:** `tools/package-release.py` validates ELF `e_machine`, Mach-O `cputype`, and PE `Machine` headers on all 3 binaries before archiving (`.tar.gz` POSIX ustar for Linux/macOS, `.zip` for Windows). Keep `src-tauri/icons/icon.ico` and `src-tauri/icons/icon.icns` in sync via `python3 tools/build-brand-icons.py --platform-only` whenever branding changes.
- **Capability audit & P0/P1 implementation status (updated 2026-11-29):** All 7 P0 local-core exit-gate slices (PAR-01 raw-byte fidelity & failure-complete capture, PAR-02 shared routing/DNS/SOCKS5/pass-through/mTLS/multi-listener, PAR-03 dual-leg HTTP/2 multiplexing + SSE streaming, PAR-05 lossless span Inspector/Smart Decode/Comparer [`stable`], PAR-08 sessions/secrets/single-flight refresh, PAR-10 lazy O(1) fuzzing/shared resource pools/restart recovery, PAR-28 scoped API tokens/version negotiation/idempotency/sequenced event cursors/CLI parity) and core P1 workbench slices (PAR-04 HTTPQL & capture policy, PAR-07 Replay groups/last-byte sync/H2 burst/cURL, PAR-09 payload sources & processors, PAR-12 OpenAPI/Postman/GraphQL import, PAR-16 multi-identity authz matrices, PAR-18 self-hostable local HTTP OAST correlator, PAR-19 WebSocket RFC 6455 reassembly & reconnectable conversation replay, PAR-20 passive surface extraction & soft-404 discovery, PAR-21 Sequencer/JWT/SAML inspectors, PAR-22 manual findings/collections/redacted HTML+SARIF+JSON+CSV reports, PAR-24 declarative workflows & rewrite presets, PAR-26 versioned archives/HAR 1.2/Burp XML, PAR-27 Command Palette `Ctrl+K`/layout persistence/a11y) are implemented and verified with loopback fixtures. Remaining planned tracks require external runtimes, specialized check families, or benchmarks (PAR-06/11 browser automation, PAR-13/14/15/17 check registry & deep checks, PAR-23/25 extension SDK/catalog, PAR-29 LLM agent tasks, PAR-30 benchmarks & live PostgreSQL verification).
- **Quickscan modes and pacing (2026-11-30):** `crawl` skips findings; `crawl_and_audit` defaults to passive checks and can run bounded `basic_active` query probes. The API, CLI, and Site Map share `requests_per_second` (0.1–100), with a per-job gate across crawl and audit. Place that gate after shared pool admission and re-check live scope after waiting; pacing before pool admission can bunch target requests when the pool queue releases. Verify via `cargo test --locked --offline -p spidertron-node --test api_integration quickscan_ -- --nocapture` on loopback (this managed shell needs the rustup toolchain bin directory first on `PATH` and loopback permission). These modes still use static GET discovery and the three existing heuristic probes; PAR-11 and PAR-13 remain open.
- **Selected Site Map audits (updated 2026-12-01):** Context actions on host/directory/endpoint nodes use `POST /api/projects/{pid}/sitemap/audit`, reusing persisted Quickscan job progress/cancellation with `operation=selected_audit`. Resolve `node_id` against the server-built tree before dispatch; never trust a client-supplied host/path or auto-add scope for a manual audit. Select distinct recorded exchanges through exact-origin cursor pages, honor the configured 1–5,000 item and active-request budgets, exclude scanner probes, re-check live scope before each item, and label genuine budget truncation `incomplete`. The loopback `sitemap_selected_audit_targets_endpoint_directory_and_host` and `sitemap_retains_old_endpoint_past_snapshot_limit_and_audits_it` tests cover branch selection and an endpoint older than 25,000 newer exchanges.
- **Full-history Site Map paging (verified 2026-12-01):** Use `list_project_exchange_summaries_page` with the `(project_id, sequence_num)` index and an exclusive sequence cursor, merging bounded 1,000-row pages into `SiteMapBuilder`. Keep only distinct nodes and linked finding references between pages. A 25,001-exchange loopback fixture proves an older endpoint is visible and can launch a selected active audit; a 25,003-row SQLite fixture proves no page loss or duplication. PostgreSQL query behavior still needs live verification, and the complete JSON/desktop node tree still needs lazy delivery for very high cardinality. Earlier 25,000-snapshot notes describe past releases.
- **Active signal baselines (2026-11-30):** Require a valid stored response baseline, then compare decoded response bodies and parsed response headers against it before reporting active reflection, SQL-error, or header-injection signals; raw response text includes headers and can create false positives. Require HTML content type for XSS reflection leads, SQL-specific error text for SQL leads, and label all three existing checks medium-confidence until independent confirmation exists. Keep probe exchange and baseline IDs in evidence. The loopback `active_signals_compare_baselines_on_synthetic_vulnerable_and_fixed_targets` fixture has positive and negative targets and verifies exactly three logged probes per valid target.
- **Subtle parser/async pitfalls verified & fixed (2026-11-29):**
  - Never call blocking `std::process::Command::output()` inside default single-threaded `#[tokio::test]` against an in-process `RunningNode`; use `tokio::process::Command` + `#[tokio::test(flavor = "multi_thread", worker_threads = 2)]`.
  - Never blindly URL-decode Base64 strings without checking `.contains('%')` (`form_urlencoded` turns `+` into spaces and corrupts Base64).
  - XML tag extraction (e.g., `<response>` vs `<responselength>`) must loop past prefix-colliding tags instead of returning `None` on the first non-boundary hit.
  - Inline prose secret redaction (`redact_text`) must cover both line-prefix HTTP headers and inline `Bearer`/`Basic`/`Cookie` tokens, and passive/custom-check workflow outputs must redact `output_text` alongside traces and finding evidence.

- **Brand assets and static website (2026-11-29):** `site/assets/spidertron.svg` is the primary icon master. Run `python3 tools/build-brand-icons.py` (Inkscape) to sync native PNGs, favicons, and `ui/public/spidertron.svg`; run `node tools/build-social-card.mjs` to rebuild the robot-containing 1200x630 SVG/PNG. Open Graph/Twitter must reference `og-card.png`, not SVG. `python3 tools/check-site.py` checks metadata, mascot inclusion, and icon synchronization. See `docs/BRANDING.md`. The website remains buildless; it does not require the Vue dependency install.
- **Website copy (2026-11-29):** Keep public-site text minimal and factual: product description, current features, install/source/docs links. Preserve the approved robot artwork and dark orange palette; omit quips, marketing narratives, and repeated pitches. The binary self-updater does not replace installed launcher icons; rerun `install.sh` to refresh those assets in a branding release.
- **Tauri v2 MSRV with `rustc 1.91.1` (discovered 2026-11-29):** Latest `tauri@2.13+` / `gtk@0.19+` / `webkit2gtk@3.0` crates require `rustc 1.92`. Setting `[workspace]\nresolver = "3"` and `rust-version = "1.91.1"` in `src-tauri/Cargo.toml` engages Cargo's MSRV-aware resolver so it automatically selects the newest Tauri v2 crate graph compatible with `rustc 1.91.1`.
- **Tauri v2 `custom-protocol` & WebKitGTK CORS (discovered 2026-11-29):**
  - `tauri`'s `default` features do **not** include `custom-protocol`, so plain `cargo build --release --manifest-path src-tauri/Cargo.toml` compiles in `cfg!(dev)` mode pointing WebKitGTK at `devUrl` (`http://127.0.0.1:5173`) instead of embedding `ui/dist`. Always keep `default = ["custom-protocol"]` (`custom-protocol = ["tauri/custom-protocol"]`) in `src-tauri/Cargo.toml` (use `--no-default-features` only when running against Vite HMR).
  - Under `tauri://localhost`, WebKitGTK enforces Fetch-spec CORS where `Access-Control-Allow-Headers: *` does **not** permit `Authorization`. Always use `AllowOrigin::mirror_request()` / `AllowMethods::mirror_request()` / `AllowHeaders::mirror_request()` on the Control API `CorsLayer`.
  - Both CI (`.github/workflows/ci.yml`) and `tools/release-smoke.py` now launch `spidertron-desktop` live under `xvfb-run` and assert embedded node startup, IPC `get_node_connection`, authenticated `GET /api/status`, and `/api/ws` connection.
- **Linux GNOME Wayland Dock & Pinning (`enableGTKAppId` + `g_set_prgname`, discovered 2026-11-29):**
  - Tauri v2 defaults `app.enableGTKAppId` to `false`, causing GTK3 to register an anonymous `GtkApplication` (`gtk_surface1` `application_id = nil`) and emit `xdg_toplevel.set_app_id("spidertron-desktop")`, so GNOME Shell / Ubuntu Dock treats the window as window-backed and hides **Pin to Dock**.
  - Always keep `"identifier": "org.spidertron.Spidertron"`, `"app": { "enableGTKAppId": true }`, `g_set_prgname("org.spidertron.Spidertron")` in `src-tauri/src/lib.rs`, and install `$XDG_DATA_HOME/applications/org.spidertron.Spidertron.desktop` (`StartupWMClass=org.spidertron.Spidertron`, `StartupNotify=true`, `Icon=org.spidertron.Spidertron`). Unset `DBUS_SESSION_BUS_ADDRESS` and `WAYLAND_DISPLAY` (with `GDK_BACKEND=x11`) in headless `xvfb-run` tests so single-instance GTK D-Bus registration never collides with an active desktop session.
- **SQLite / PostgreSQL Portability & Logging Rules (ratified 2026-11-29):**
  - Every outbound request and inbound response across Proxy, Intercept, Replay, Automate, Scanner, and CLI MUST be logged into `exchanges`.
  - All domain tables are strictly partitioned by `project_id` and keep standard SQL-92 / PostgreSQL-compatible types (`TEXT` UUID PKs, `BIGINT`, `BLOB`/`BYTEA`, explicit FKs, no SQLite-only `AUTOINCREMENT`/`ROWID` reliance) behind `ProjectStore` so PostgreSQL can plug in cleanly when datasets scale.
  - All requests and control mutations carry named attributions (`actor_name`, `actor_kind`, `task_id`) recorded in `exchanges` and the `actions` audit ledger (supporting `X-Spidertron-Actor`, `X-Spidertron-Actor-Kind`, `X-Spidertron-Task` headers and proxy-auth `Basic actor:task_id`).
- **Large-project storage verification (2026-11-30).** Both backends cap `list_exchanges` at 5,000 rows per call. Project archive export, HAR/Burp XML export, and `migrate_store` each consume a single page. HTTPQL and custom History sorting also run on a single capped batch. Use fixtures beyond 5,000 exchanges when verifying completeness in these paths. `postgres_compliance_when_url_configured` returns early without `SPIDERTRON_TEST_PG_URL`. With a URL, it exercises store compliance. The existing migration roundtrip uses SQLite for both ends.
- **Passive findings verification (2026-11-30).** Verify exact rule IDs for paired protected and unprotected local responses, linked to the captured exchange in both the findings API and event feed. Quickscan counts newly saved findings. Site Map matches branch findings against a separate 250-exchange list, so older findings can be missing there. If the Snap Cargo launcher fails in a restricted shell, use the matching toolchain binaries directly. Loopback fixtures require permission to bind temporary local ports.
- **Quickscan completion (2026-11-30).** A job can finish as `completed` with only redirects in its recorded exchanges. Check saved response statuses before treating completion or the page count as discovery coverage. The saved `max_depth` is the configured limit. The run record has no reached-depth counter.
- **Canonical domain crawl (2026-11-30).** Two saved runs stopped after four `301` responses to the `www` counterpart of the entered host. Quickscan now includes that counterpart while respecting Exclude rules, and bounds discovered URLs to the requested domain even when project scope contains another host. Verify with a loopback DNS-override fixture that follows the redirect and reaches a deeper page.
- **Site Map scan entry points (2026-11-30).** Use the node's full `id` URL when starting Quickscan from a tree row. The former host-row action used only its label and could lose the captured scheme and port. Directory and endpoint row actions pass their path as the starting URL; the configured depth applies from that seed.
- **Tauri v2 Linux `-dev` packages (checked 2026-11-29 on Ubuntu 26.10):** Runtime libraries (`libwebkit2gtk-4.1-0`, `libgtk-3-0t64`, `librsvg2-2`, `libayatana-appindicator3-1`) and `libssl-dev` are installed, but `pkg-config` reports `webkit2gtk-4.1` and `gtk+-3.0` dev headers missing.
  - On this Ubuntu 26.10 (`stonking`) host, `libbz2-1.0` and `bzip2` were left at orphaned `1.0.8-6ubuntu0.1` (sorting newer than `stonking/main`'s `1.0.8-6build2`), blocking `libbz2-dev` → `libcairo2-dev` → GTK/WebKitGTK dev headers. Pinning both `libbz2-1.0=1.0.8-6build2` and `bzip2=1.0.8-6build2` installs cleanly with zero removals (pinning only `libbz2-1.0` would try to remove `build-essential`/`dpkg-dev`!):
    ```bash
    sudo apt update && sudo apt install --allow-downgrades libbz2-1.0=1.0.8-6build2 bzip2=1.0.8-6build2 libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev
    ```
  - Meanwhile, `spidertrond` + `ui/` (Vite) can be developed and tested in a standard browser immediately.
- **Corepack parent `package.json` trap (checked 2026-11-29):** If a parent directory outside the repo has a `package.json` declaring another `"packageManager"`, Corepack will reject `pnpm` commands run inside subdirectories that don't yet have their own `package.json`. Always include `"packageManager": "pnpm@10.34.1"` in `ui/package.json` (and root `package.json` if present) so Corepack routes cleanly to `pnpm`.
- **Available local toolchains (checked 2026-11-29):** `rustc 1.91.1`, `cargo 1.91.1`, `node v24.19.0`, `pnpm 10.34.1` (mandatory for JS/TS), `sqlite3`, `python3`, `uv`, `go`, `gh`.
- **Managed host Cargo PATH trap (verified 2026-12-01):** A plain `cargo check` can resolve to a Snap `rustup.cargo` wrapper and fail with "cannot run snap applications" even though the direct Rust toolchain works. For local offline checks, prefix `PATH=/home/pierce/.rustup/toolchains/1.91.1-x86_64-unknown-linux-gnu/bin:$PATH`; the Tauri `cargo check --locked --offline --manifest-path src-tauri/Cargo.toml` then completes.
- **Memory indexing (`qmd`) & MCP (`mcporter`):** Not currently installed on `PATH` (checked 2026-11-29). Use `rg -n "<query>" memory/` until `qmd` is installed.

## Agent Tips

- Follow the `recurse.bot` etiquette loop: read `AGENTS.md`, `FEATURES.md`, `MEMORY.md`, and `SKILLS.md` at the start of substantial tasks.
- Search `memory/` before making architectural decisions or repeating past investigations.
- Check https://recurse.bot roughly once a week for etiquette updates worth adapting, and log the check in `memory/logs/`.

## Tooling Preferences

- Prefer inspectable, repeatable CLI tools and shell workflows ("bash is all you need").
- Use `gh` for GitHub repository, issue, and PR workflows.
- Use `mcporter` for MCP interactions if/when MCP tooling is adopted.
- Build small Python CLI helpers (e.g., via `uv` / `python3`) when bash needs sharper structure.

## Memory & Skills Structure

- Keep `MEMORY.md` as the compact map for `memory/notes/`, `memory/people/`, and `memory/logs/`.
- Keep `SKILLS.md` as the compact catalog for reusable procedures.
- Keep detailed procedures in `skills/<name>/SKILL.md`.
- Use `curator` as the default skill for creating, revising, consolidating, and pruning skills.

## Harness Compatibility

`AGENTS.md` is canonical. Symlinks keep other agent harnesses reading the exact same source of truth:

```bash
ln -s AGENTS.md CLAUDE.md
ln -s AGENTS.md GEMINI.md
```

## Rapport & Reflection

- Record durable collaboration preferences, tone, and workflow cues in `memory/people/` (keeping public-repo hygiene in mind).
- Keep this file concise as the codebase grows—consolidate older guidance into `memory/notes/` or `skills/` when appropriate.
- Ask before imposing new customs or expanding scope beyond agreed project goals.
