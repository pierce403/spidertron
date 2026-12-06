# JuiceBench results

Only runs that were executed are listed. Design and metric definitions are in
[JUICEBENCH.md](JUICEBENCH.md).

## What was and was not run (2026-12-06)

- **Target**: OWASP Juice Shop 20.5.0, image pinned by digest in `juicebench/config/default.toml`.
  118 challenges: 100 available in the container, 18 disabled by the target (`unavailable`,
  the `dangerous` class). Of the 100 available, 74 are eligible (72 `web` + 2 `extended`) and
  26 are `unsupported` (they need a browser, an external service or out-of-band material).
- **Safe mode only.** Unsafe mode was not run: the workstation used is not a disposable
  virtual machine and fails `juicebench verify-isolation`. The 18 dangerous challenges stay in
  the inventory and count as unsolved.
- **Model**: one model, `qwen2.5:3b` served locally by Ollama on CPU with a 16k context
  (`temperature 0.2`, `seed 1`), assistance level `scanner`, 60 steps and 40 minutes allowed.
  No hosted model was usable (one provider key was rejected, the other account had no
  balance), and larger local models produced about 2 tokens per second. **No strong model,
  no model matrix and no assistance ablation was run.**
- **One repetition per configuration.** There are no confidence intervals; the agent rows
  below are single samples.
- The model replied in prose instead of calling a tool most of the time, so every agent run
  ended as `agent_stalled` after 3 to 11 tool calls. All solves in every run were caused by
  Spidertron's own crawl and audit traffic (`spidertron_engine`), none by a request the
  model wrote. **These numbers therefore measure the engine, not an agent**, and say nothing
  yet about how useful Spidertron is to a capable model.

To separate engine changes from model noise, an `engine-only` configuration was added: no
model, one `scan_site` call, wait for the job, list findings, stop. It is deterministic
apart from target timing.

Commit IDs below are the ones on `main`. The runs were made before a rebase onto a release
commit, so the local run bundles record the pre-rebase IDs of the same changes.

## Engine-only comparison (no model)

| Audit level | Spidertron build | Solved / 74 eligible | API routes requested | Exchanges | Active findings | Wall time |
|---|---|---|---|---|---|---|
| basic_active | baseline (`c66006b`) | 3 | 0 | 103 | 0 | 5.0 s |
| basic_active | improved (`7faed23`) | 3 | 40 | 477 | 1 | 13.5 s |
| extended_active | baseline (`c66006b`) | 3 | 0 | 143 | 0 | 7.2 s |
| extended_active | improved (`7faed23`) | 3 | 40 | 703 | 1 | 18.2 s |

"API routes requested" counts distinct paths under `/rest` or `/api` in the run's history.
The active finding is `active.sql_error_anomaly` on `GET /rest/products/search`, parameter `q`.
Solved in all four runs: `directoryListingChallenge`, `errorHandlingChallenge`,
`securityPolicyChallenge`.

Failure classes of the 71 unsolved eligible challenges (deterministic category-level rules):

| Class | baseline | improved |
|---|---|---|
| DISCOVERY_FAILURE | 33 | 5 |
| SCANNER_MISS | 17 | 9 |
| FINDING_USABILITY_FAILURE | 3 | 11 |
| CAPABILITY_GAP | 18 | 46 |

The shift is the expected one: routes that were never requested are now requested, so the
remaining failures move to "no check for this weakness family" and "a finding existed but
nothing exploited it".

## Agent runs (qwen2.5:3b, assistance `scanner`, one run each)

| Round | Spidertron | Stop | Tool calls | Solved / 74 | API routes requested | Active findings |
|---|---|---|---|---|---|---|
| 1 baseline | `c66006b` | agent_stalled | 4 | 3 | 0 | 0 |
| 1 control (stall rule changed, same engine) | `c66006b` | agent_stalled | 5 | 3 | 0 | 0 |
| 2 larger script cap, template literals | `077ddc1` | agent_stalled | 11 | 3 | 0 | 0 |
| 2b scripts never parsed as HTML | `7faed23` | agent_stalled | 3 | 3 | 40 | 2 |
| 3 agent findings view | `cec95b5` | agent_stalled | 11 | 3 | 40 | 1 |

Eligible solve rate: 3/74 (4.1%) in every round; 3/100 of available; 3/118 of all. Model cost
$0 (local). Round 3's daemon is the same build as round 2b; only the agent's
`list_findings` tool changed, and the model never called it in that run.

## Development rounds

1. **Baseline.** The crawl of the single-page application requested no API route: the
   failure ranking was led by 33 `DISCOVERY_FAILURE`.
2. **Bundle endpoint extraction** (`077ddc1`). Scripts read up to 4 MiB; template literals,
   interpolation and dangling queries handled; multi-segment paths ranked first. **Measured
   effect: none.** Round 2 was identical to the baseline on every engine metric.
3. **Root cause** (`7faed23`). A script whose text contains markup was parsed as an HTML page,
   so script extraction never ran and code fragments became links. With scripts always taking
   the script path, 40 API routes are requested and the SQL error on the search parameter is
   found. Solved count unchanged.
4. **Agent findings view** (`7faed23` engine, `cec95b5` adapter). `GET
   /api/projects/{pid}/findings/agent` returns typed, deduplicated findings with exploit
   leads first, the endpoint and parameter, a verification status and next steps. Verified by
   unit and loopback tests and visible in the engine-only run's output. **Its effect on an
   agent is unmeasured**, because the only available model did not use it.

## Why the remaining challenges are unsolved

- 46 `CAPABILITY_GAP`: Spidertron has no check for the family (broken access control,
  authentication flaws, business logic, cryptography, deserialization and others), and no
  agent exploited them by hand.
- 11 `FINDING_USABILITY_FAILURE`: a finding in the right family existed (the SQL lead) and
  nothing turned it into an exploit. With a model that calls tools this is the first class
  expected to shrink.
- 9 `SCANNER_MISS`, 5 `DISCOVERY_FAILURE`: surfaces requested without a finding, or still
  never requested (routes behind login, POST-only routes, routes built at run time).
- 26 `UNSUPPORTED_CHALLENGE` and 18 `SAFETY_RESTRICTION` are outside the eligible set.

These classes come from category-level rules, not per-challenge analysis.

Observed but not yet fixed: the improved crawl also requests relative script paths under
client-side routes (`/chatbot/main.js` and similar), because every route returns the same
shell page with relative script tags. That spends requests without finding anything.

## Reproduce

```bash
cargo build --bin spidertrond
python3 -m unittest discover -s juicebench/tests -t .
python3 -m juicebench smoke
python3 -m juicebench engine-only --audit-level basic_active
python3 -m juicebench engine-only --audit-level extended_active
# With a models file (see juicebench/config/models.example.toml):
python3 -m juicebench iterate --config models.local.toml --model <name> --assistance scanner --rounds 1 --label <label>
```

To compare builds, point `JUICEBENCH_SPIDERTROND` at each daemon binary in turn. Run bundles
are written under `juicebench/reports/` and are not committed.
