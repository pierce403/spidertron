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

1. Build the daemon from the commit that adds `POST .../scan/sql-union`, save it under
   `tmp/juicebench-bin/`, set `context_chars = 60000` in the models file.
2. Measure runner thread counts (6, 12, 16) on one fixed prompt while no run is active and
   keep the fastest.
3. Rerun Qwen4 `scanner`, then `confirmed`, and compare with the baselines above. Watch
   whether `confirm_sql_union` is called and whether its template is used.
4. If the score moves, repeat the better configuration to three runs before claiming it.
5. Then the `raw` and `discovery` levels for the four-level comparison.
   Observed 2026-12-06: the crawler still requests bundle names under client-side routes
   (`/20/socket.io/main.js`, about 4,800 of 4,900 crawl requests in run `204726-11ad74`).
   Wasteful but not blocking; fix when the crawl budget matters.
6. Next engine candidates from the failure list: an authenticated-session helper for the
   agent (register, login, bearer token reuse), access-control differencing between two
   identities, and a CLI command for the SQL UNION confirmation.

## Engine changes made for the benchmark so far

| Change | Commit | Measured effect |
|---|---|---|
| Script endpoint extraction (4 MiB, template literals) | `077ddc1` | none on its own |
| Scripts never parsed as HTML | `7faed23` | API routes requested 0 → 40; first SQL lead |
| Agent findings view | `7faed23`, `cec95b5` | used by the 3B model on the new Ollama; score effect unmeasured |
| Application map (`surface/agent`), catch-all documents read once | `97fff7f` | engine-only: 477 → 365 requests, same routes and findings; agent effect unmeasured |
| SQL UNION confirmation (`scan/sql-union`, tool `confirm_sql_union`) | `b922124` to `1f7e939` | Qwen4 scanner 4 → 7 of 74 (one run each); schema and user table read by step 10 |
| Declared script calls: real scripts chosen by content type, base fields and mid-path parameters resolved | this commit | map on recorded Juice Shop traffic: 0 → 58 unsent declared calls (the write API); benchmark effect unmeasured |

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
