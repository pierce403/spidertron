# JuiceBench checkpoint and next actions

A development agent resuming this work should read this file, then
[JUICEBENCH-RESULTS.md](JUICEBENCH-RESULTS.md) for measured numbers and
[JUICEBENCH.md](JUICEBENCH.md) for design. Everything here is observed state, not intent.

## State on 2026-12-06 (after the Qwen4 baselines)

- **Best verified score:** 4 of 74 eligible (5.4%), Qwen4 at assistance `scanner`, run
  `20261206-101621-023a09`; 3 of the 4 were requests the model wrote. `confirmed` baseline:
  3 of 74. One repetition each. Full table in JUICEBENCH-RESULTS.md.
- **Primary model:** Qwen4-35B-A3B (`qwen4:35b-a3b`, Q4_K_M, 36 GB) through a user-level
  Ollama 0.40.21 on `127.0.0.1:11435`, CPU only, 32K context, about 5 tokens/s generated and
  2 to 3 minutes per model call. Tool calling is reliable (157 calls, no stalled run).
- **Bottlenecks measured:** (1) throughput, about 35 to 50 model calls per 2-hour run; the
  runner uses 6 of 22 threads and that is untested; (2) the model hand-guesses SQL UNION
  context and column count for 25 to 40 steps without success; (3) adapter defects that
  discarded request bodies and returned CSS (fixed).
- **Hardware:** Framework laptop, Intel Core Ultra 7 165H (16 cores, 22 threads), 91 GiB RAM,
  Intel Arc integrated graphics only.
- **Unsafe mode:** not run and not to be run on this laptop (`juicebench verify-isolation`
  fails by design here). The 18 dangerous challenges count as unsolved.

## Local setup that is not in the repository

| What | Where |
|---|---|
| User-level Ollama binaries | `tmp/ollama/dist/bin/ollama` under the main checkout |
| Its models | `tmp/ollama/models` |
| Start it | `OLLAMA_HOST=127.0.0.1:11435 OLLAMA_MODELS=<models> OLLAMA_KEEP_ALIVE=2h OLLAMA_NUM_PARALLEL=1 OLLAMA_CONTEXT_LENGTH=32768 ollama serve` |
| Models file | `tmp/juicebench-models.toml` (entries `qwen4`, `qwen3b-new`; copy the shape from `juicebench/config/models.example.toml`, add `request_timeout_s` and `max_tokens`) |
| Saved daemon builds | `tmp/juicebench-bin/spidertrond-<commit>`; point `JUICEBENCH_SPIDERTROND` at one |

`tmp/` is ignored by git. Rebuild any of it from the commands in this file.

## Resume

```bash
python3 -m unittest discover -s juicebench/tests -t .
python3 -m juicebench smoke
python3 -m juicebench engine-only --audit-level basic_active
python3 -m juicebench iterate --config <models.toml> --model qwen4 --assistance scanner --rounds 1 --label <label>
```

Rules that keep comparisons valid: do not edit `juicebench/*.py`, rebuild the daemon a run
points at, or commit while a run is queued behind another; keep one daemon binary per
measured revision; run nothing CPU-heavy beside a model run.

## Next actions, in order

State on 2026-12-07 04:10: daemon `tmp/juicebench-bin/spidertrond-0f70a14` is the current
build (schema read after a UNION confirmation; refused-file check reachable from
`scan_request`). Harness has provider retries. One `scanner` run on `f8a185a`
(`033803-2f0044`, label `qwen4-finish-scanner-2`) was in progress and is not yet recorded;
the run before it (`033147-d7a3d8`) died on a provider error and does not count.

1. Run Qwen4 `scanner` on `0f70a14` three times with the current harness, so the
   configuration has a spread instead of single runs. Check that `dbSchema` now comes from
   `confirm_sql_union` (engine-caused) and whether a `scan_request` on a refused `/ftp` file
   produces the null-byte finding.
2. Then one run with `context_trim_fraction = 0.35` in the models file: three history trims
   cost about 29% of run `204726-11ad74` because the whole prompt is re-read after each.
3. Measure runner thread counts (6, 12, 16) on one fixed prompt while no run is active.
4. Then the `raw` and `discovery` levels for the four-level comparison.
5. Usability gap seen in every recent run: Qwen4 starts `crawl` (crawl only, passive) and
   almost never `scan_site`, so active checks run only on requests it passes to
   `scan_request`. Decide how Spidertron should surface "these pages have not been audited".
6. The browser crawl still requests bundle names under client-side routes (about 4,800 of
   4,900 crawl requests in run `204726-11ad74`); the crawl runs beside the model, so it does
   not cost steps.
7. Engine candidates from the failure list: an authenticated-session helper for the agent
   (register, login, bearer token reuse), access-control differencing between two identities,
   and a CLI command for the SQL UNION confirmation. The model pastes a full bearer token
   into every authenticated call (run `013112-6aa781`), which fills the context.

## Engine changes made for the benchmark so far

| Change | Commit | Measured effect |
|---|---|---|
| Script endpoint extraction (4 MiB, template literals) | `077ddc1` | none on its own |
| Scripts never parsed as HTML | `7faed23` | API routes requested 0 → 40; first SQL lead |
| Agent findings view | `7faed23`, `cec95b5` | used by the 3B model on the new Ollama; score effect unmeasured |
| Application map (`surface/agent`), catch-all documents read once | `97fff7f` | engine-only: 477 → 365 requests, same routes and findings; agent effect unmeasured |
| SQL UNION confirmation (`scan/sql-union`, tool `confirm_sql_union`) | `b922124` to `1f7e939` | Qwen4 scanner 4 → 7 of 74 (one run each); schema and user table read by step 10 |
| Declared script calls: real scripts chosen by content type, base fields and mid-path parameters resolved | `0163cf4` | map on recorded Juice Shop traffic: 0 → 58 unsent declared calls (the write API); benchmark effect unmeasured |
| `/metrics` probe; null-byte extension filter check on refused files (`active.null_byte_extension_filter_bypass`) | `f8a185a` | synthetic fixtures only; runs only when the model starts `scan_site` or `scan_request`, which Qwen4 rarely does |
| Harness: grader read before each call (attribution v2), early `finish` declined up to twice, configurable trim depth | next commit after `f8a185a` | run `005508-898a3c` stopped itself at 36 of 120 minutes with 5 solves; effect of the refusal unmeasured |
| Schema read after a UNION confirmation (`read_schema`, SQLite only); refused-file check from direct scans | `0f70a14` | fixtures only; no benchmark run yet |

## Known blockers and failed experiments

- Hosted models: none usable (no valid key or credit). Not needed now; inference is local.
- `qwen2.5:3b` on Ollama 0.6.2: stalled in every run; do not use that backend.
- Larger local models on the old Ollama (24B): about 2 tokens per second, unusable.
- Category-level failure classes are coarse; per-challenge diagnosis needs a model that acts.

## New evaluation workstream: Codex / Daybreak

- Run `python3 -m juicebench provider-check` to inspect Codex CLI flags **without invoking a model, authenticating, or incurring charges**. This is a prerequisite probe, not a working Codex benchmark adapter.
- Implement an isolated Codex harness bridge exposing only the same Spidertron allowlisted tools through an audited broker. Explicitly deny the Codex shell, browser, web and other target access; prove this with negative tests before scoring any runs.
- Check whether the user has access to **GPT-6 Sol** in their official Codex installation. Discover its actual available model identifier; don't guess a model slug or silently substitute a different one. Use the provider's actual event stream, track tokens, cost and tool calls, and preserve equivalent benchmark targets/limits.
- Once verified, compare Qwen4 with Codex at matched assistance levels on fresh instances, repeated where affordable, after each meaningful engine change. Update the results ledger and keep all unsupported/unavailable configurations explicit.
- Treat Codex Security / Daybreak Defense Factory as a **separate source-code security audit track**, not a black-box Juice Shop competitor. Daybreak cyber-access mode in Codex requires independent account entitlement and does not grant model access. Do not launch paid scans without authorization and budgets.
- Full details and required feedback-loop behavior: [JUICEBENCH.md](JUICEBENCH.md#codex-and-daybreak-evaluation-track-planned-preflight-implemented).

## Operator clarification: prioritize Codex Daybreak Blue comparison

The operator expects the **Framework benchmark machine** to have Codex with
**Daybreak Blue** enabled. Treat this as an availability hypothesis, not proof
of entitlement or benchmark readiness. As the next optional evaluation task:

1. On that machine, run `python3 -m juicebench provider-check`; inspect
   the installed Codex CLI, authenticated model list, and available cyber
   access modes. Confirm the actual GPT-6 Sol model identifier and whether
   Daybreak Blue is authorized; do not silently fall back.
2. Implement and test the isolated Spidertron-only Codex adapter before any
   scored attack run. Keep shell, browsing, general networking, target source
   and grader completely inaccessible to the attacking agent.
3. Run one budgeted, fresh-instance, safe-mode Codex/Daybreak Blue diagnostic
   benchmark, then matched repeated comparisons against Qwen4 if valid.
4. **Beyond solves**, capture and analyze specific missing Spidertron
   capabilities exposed by the stronger agent: required operation, blocked
   step, evidence IDs, whether it was a harness failure or engine gap,
   generalized fix proposal, expected benefit to Qwen4, and regression test.
5. Feed validated proposals into `FEATURES.md` as tracked requirements and
   into the next optimization cycle. Implement general fixes in Spidertron,
   rerun Qwen4 and Codex controls, and document actual before/after changes.
   Do not treat unverified model suggestions as confirmed vulnerabilities.
6. Record entitlement failures, cost/accounting limits, unavailable
   configurations, and incomplete runs honestly. Never bypass Daybreak
   access restrictions or unsafe-mode isolation requirements.

This workstream is a *priority*, not a statement that Codex has already
been run or that Daybreak Blue access is verified.
