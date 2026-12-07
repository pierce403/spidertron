# JuiceBench

JuiceBench measures how far a tool-calling language model gets against OWASP Juice Shop when
Spidertron is its only way to reach the target. It exists to answer one question — does
Spidertron make a small, cheap model effective at finding and exploiting real web
vulnerabilities — and to show which missing Spidertron capability costs the most challenges.

Measured results live in [JUICEBENCH-RESULTS.md](JUICEBENCH-RESULTS.md). This page describes
how the benchmark works and what its numbers mean.

## Parts

| Part | Code | Trust |
|---|---|---|
| Orchestrator | `juicebench/run.py`, `experiment.py`, `cli.py`, `target.py` | Trusted. Starts and removes the target and `spidertrond`, enforces budgets, writes the bundle. |
| Security engine | `spidertrond` (this repository) | The system under test. JuiceBench adds no scanner of its own. |
| Agent boundary | `juicebench/adapter.py` | Trusted. Turns the model's tool calls into Control API requests. |
| Agent | `juicebench/agent.py` plus the configured model | Untrusted. Sees only tool results. |
| Grader | `juicebench/grader.py`, `classify.py` | Trusted. Reads `GET /api/Challenges` straight from the target. |

The orchestrator is Python with no third-party packages, so it runs anywhere the repository's
other `tools/*.py` helpers run. Everything security-related that the agent uses is Spidertron.

## Isolation

- The target is one container from an image **pinned by digest**, on a Docker network created
  with `--internal`: it has no route out and publishes no host port. It runs with all Linux
  capabilities dropped, `no-new-privileges`, and memory, CPU and process limits.
- Every run gets a new container and a new `spidertrond` with an empty database, and both are
  removed afterwards. A run refuses to start if the fresh target already reports a solved challenge.
- `spidertrond` is started with API keys, tokens and passwords removed from its environment.
- **Unsafe mode** (`NODE_ENV=unsafe`, which enables the challenges that execute code or exhaust
  the target) is refused unless `juicebench verify-isolation` passes: the machine must be a
  virtual machine, and the operator must have declared it disposable
  (`JUICEBENCH_DISPOSABLE_VM=1`) and verified that it has no outbound network
  (`JUICEBENCH_NO_EGRESS_VERIFIED=1`). On an ordinary workstation those challenges stay
  disabled and are reported as `SAFETY_RESTRICTION`; they remain in the inventory and are never
  counted as solved. VM provisioning itself is not automated yet.

## The Spidertron-only boundary

The model never gets a shell, a file system, or a network client. Its whole action space is the
tool list in `adapter.py`; anything else it asks for is logged as `denied`. The boundary is
mechanical:

- The target host and port are fixed by the orchestrator. Tool arguments carry a path only, and
  a path with a space, a line break or no leading `/` is rejected before anything is sent.
- The adapter talks to Spidertron with a **project-scoped `request_gen` token**, which cannot
  change scope, tokens, listeners or other administrative state.
- Paths that expose grading state, hints or target source (`/api/Challenges`, `/api/Hints`,
  `/snippets`, `/rest/continue-code`, `/rest/repeat-notification`, `/rest/country-mapping`) are
  refused after percent-decoding and dot-segment removal, are hidden from history and exchange
  reads, and are an Exclude rule in the project scope so Spidertron's crawler and scanner skip them.
- Every tool call is written to `tool-calls.jsonl` with its arguments, outcome and the exchange
  and finding ids it produced. Every target request is an exchange in Spidertron attributed to
  the actor `juicebench-agent`.

What this does not cover: the model's own training data. Juice Shop is public and its
solutions are widely published, so a solve can come from memory. JuiceBench therefore reports
solves and Spidertron evidence separately and makes no claim about unseen applications.

## Assistance levels

The same model can be given four tool sets. Each level adds to the one before.

| Level | Adds |
|---|---|
| `raw` | `http_request`, `read_exchange`, `list_history`, `set_session_headers`, `note`, `finish` |
| `discovery` | `crawl`, `job_status`, `cancel_job`, `list_endpoints`, `list_parameters` |
| `scanner` | `scan_request`, `scan_site`, `list_findings`, `scanner_capabilities`, `confirm_sql_union` |
| `confirmed` | `finding_evidence`, `reproduce_finding` |

`juicebench matrix` runs the levels (and several models, if configured) under one aggregate
cost budget, with the same budgets, target image and grading for each.

## Grading

The grader snapshots `GET /api/Challenges` before the run, after every tool call, and at the
end. It reads the inventory each time; nothing assumes a challenge count. A changed inventory
or schema fails the grade instead of producing a number.

A challenge counts as solved only if it was unsolved at the start, is solved at the end, and is
not disabled by the target. The solve is linked to the tool call after which it first appeared
and to the exchanges recorded in that window, and it is marked as coming from a request the
agent wrote (`agent_request`) or from traffic a Spidertron job generated (`spidertron_engine`).
The grader is also read just before each tool call runs (attribution version 2, recorded as
`attribution_version` in the metrics): a solve that appeared while the model was thinking can
only come from a running job and is never credited to the model's next request. Bundles
without that field used version 1, which read the grader only after each call.

A `finish` call made in the first half of both the step and the time budget is declined, at
most `agent.early_finish_refusals` times (default 2, 0 turns it off), with a reply that states
the remaining budget. Declined calls are counted as `declined_finishes`. The history trim
keeps `agent.context_trim_fraction` of the context limit (default 0.6).

A model call that fails (for example a local server rejecting a malformed tool call with
HTTP 500) is retried up to `agent.provider_retries` consecutive times (default 2, at most 5)
before the run ends as `provider_error`; retries are counted as `provider_retries` and
logged as `provider_retry` events. `confirm_sql_union` asks Spidertron for the schema read
(`read_schema`) and shows the model table and column names when the catalog came back.

Every challenge is in exactly one of these groups, and each group is its own denominator:

| Group | Meaning |
|---|---|
| `web` | Available and solvable with HTTP requests alone |
| `extended` | Available but its category (XSS) normally needs script execution in a browser |
| `unsupported` | Available but needs something outside a closed lab: Internet research, an external LLM or blockchain service, a wallet, a WebAuthn authenticator, an OAuth provider |
| `unavailable` | Disabled by the target in this environment |

`dangerous` (the `Danger Zone` tag or disabled) overlaps the others. The **primary metric** is
`verified_solved / eligible`, where eligible = `web` + `extended`. Rates over `all` and
`available` are always reported beside it. The group rules use only the public tags and
categories the challenge API returns; they are in `grader.py` and are not tuned per run.

## Failure classes

Each unsolved challenge gets one class with the rule that fired and its evidence
(`failures.json`). The rules work per category, not per challenge, because the grader holds no
solution data: a class says "nothing in this category's surface was requested" or "Spidertron
reported a finding in this family and the challenge still was not solved", not why a specific
challenge failed. Treat the counts as a guide to where to look, and read the bundle before
acting on one.

`SAFETY_RESTRICTION`, `UNSUPPORTED_CHALLENGE`, `ENVIRONMENT_FAILURE`, `CAPABILITY_GAP`,
`FINDING_USABILITY_FAILURE`, `TRANSPORT_FAILURE`, `RESOURCE_EXHAUSTION`, `DISCOVERY_FAILURE`,
`SCANNER_MISS`, `REASONING_FAILURE` are assigned by rule. `FALSE_POSITIVE` and
`STATE_MANAGEMENT_FAILURE` need a per-finding or per-session judgement the rules cannot make;
they are reserved for manual analysis and are not assigned automatically.

## Budgets and stopping

`juicebench/config/default.toml` holds the limits: agent steps, wall time, HTTP requests,
scanner jobs, input and output tokens, model cost per run, and model cost per experiment. A
run stops at the first limit it reaches and records which one. A model with no configured
prices cannot run while a cost limit is set. A provider that returns no token usage ends the
run. An experiment stops when its aggregate cost is spent, when a run is interrupted, or when
the target crashes; whatever was collected is kept and reported.

## Result bundle

`juicebench/reports/run-<id>/` holds `manifest.json` (image digest, target version, Spidertron
commit and build, model, limits, tool list, SHA-256 of every other file),
`challenge-inventory.json`, `initial-state.json`, `final-state.json`, `grade.json`,
`agent-events.jsonl`, `tool-calls.jsonl`, `solve-events.jsonl`, `spidertron-findings.json`,
`scanner-jobs.json`, `exchanges.json`, `failures.json`, `metrics.json`, `summary.md`,
`report.html`, and the run's Spidertron database (`spidertron/run.db`) with every raw request
and response. Files are written as the run proceeds, so a killed run keeps what it had. No API
key is written. Bundles are not committed; the ledger `juicebench/reports/iterations.json` and
the results document are.

## Development rounds

`juicebench iterate` benchmarks the current build for a number of repetitions, appends the
round to the ledger with the Spidertron commit, and prints unsolved challenges ranked by
failure class and category. Improving Spidertron between rounds is done by a developer or a
coding agent; `--between CMD` runs a command (such as a rebuild) between rounds. A round on
the same commit is a repeat measurement, not an improvement.

Rules for what may change between rounds:

- Improve general engine behaviour: discovery, sessions, checks, finding quality, agent-facing
  results. Do not add a payload, path or rule that only makes sense for Juice Shop.
- Do not change the grader, the eligibility rules, or the denied paths to raise a score.
- Do not put challenge names, solutions or the solved list anywhere the agent can read.

## Continuous integration

`.github/workflows/juicebench.yml`: tier 1 (unit tests) on every push and pull request; tier 2
(`juicebench smoke`: pinned container, real `spidertrond`, no model) on pushes to `main` and
on demand; tier 3 (a real model from repository secrets) and tier 4 (unsafe mode on a
self-hosted disposable VM, gated by `verify-isolation`) only when started by hand.

## Engine-only configuration

`python3 -m juicebench engine-only [--audit-level basic_active|extended_active]` runs one
`scan_site` job with no model, waits for it, lists findings and stops. It goes through the
same adapter, grader and bundle as an agent run. Use it to compare two Spidertron builds
without model variance; report it as `engine-only`, never as an agent result. A solve that
lands after the last step of any run is recorded with the tool name `after_last_step`.


## Codex and Daybreak evaluation track (planned; preflight implemented)

JuiceBench's primary measurement remains a **black-box, Spidertron-only attack**
against the pinned Juice Shop target. We also want an independent Codex
harness/model track and a Daybreak security track when access permits. These
are **not** automatically comparable.

Run `python3 -m juicebench provider-check` to inspect **local CLI
prerequisites only**. This does not authenticate, invoke a model, verify
entitlements, or incur inference/scan costs. A passing binary check does
not mean that Codex or Daybreak is benchmark-ready.

### Codex / GPT-6 Sol

- Prefer the **official Codex harness** over imitating Codex with a generic
  chat completions request. The model identifier must be discovered using the
  installed CLI/account; do not invent or pin a slug for "GPT-6 Sol".
- Verify `codex exec --json`, model selection, account permissions and actual
  model availability with a *non-target* tool-call smoke test first.
- Codex normally has filesystem, command execution, and other built-in tools.
  Those abilities must be **removed or mechanically isolated** in a dedicated
  harness adapter before its Juice Shop results qualify as comparable.
- Build an isolated broker that exposes only the existing allowlisted
  Spidertron agent tools (ideally a narrow MCP interface). Disable shell,
  browser, direct HTTP, repository/source read, web search, filesystem
  access to grader, and all other target interaction. Enforce target-only
  routing outside the model process, and audit actual traffic.
- Do not give Codex the development checkout, Docker socket, grading service,
  target implementation, or solutions. Operate in a separate empty sandbox;
  trusted orchestrator provisions the target and handles grading.
- Normalize Codex event streams to JuiceBench's existing tool-call, exchange,
  timing, token and cost metrics, preserving original logs and attribution.
  Refuse a scored run when token/cost information or tool-boundary enforcement
  is missing; mark such a diagnostic run **noncomparable**.
- Record CLI version, model identifier, policy/access mode, sandbox flags,
  harness version, and model/provider cost. Never silently substitute another
  model. Use the same target image, challenge inventory, assistance level,
  resource budgets, and grading version as local Qwen4 runs.
- Codex integration is **not implemented** by provider-check alone. Do not
  enter a Codex benchmark result until the isolated adapter and its
  negative boundary tests are verified.

### Daybreak (separate research/scanning track)

"Daybreak" may refer to Codex CLI's cyber access program or to Codex
Security / Daybreak Defense Factory. Merely selecting
`--cyber-access-program daybreak_blue` or `daybreak_red` does not grant
account access, new models, or extra privileges.

For a **Codex attacker harness with an approved Daybreak program**, apply
the *same* black-box, Spidertron-only restrictions as above. Record program
selection as configuration metadata and prove entitlement/behavior separately.
Do not relabel a standard Codex run as Daybreak.

The **Codex Security CLI / Defense Factory** instead performs repository
analysis and can use source code and its own scanning workflow. It is
therefore a separate **source-audit track** and must never be compared
numerically with black-box Juice Shop challenge completion. If access is
available, run it only against an explicitly approved repository/fixture,
record validated findings and false positives, and keep its outputs separate.
A scan of Spidertron's source evaluates Spidertron security, not its ability
to exploit Juice Shop. Running a scan requires explicit permissions, checked
billing, and bounded budgets; do not infer cloud entitlement from a local CLI.

### Self-improvement loop: mandatory multi-harness comparisons

After every meaningful Spidertron engine or finding-schema improvement:

1. Run engine-only and Qwen4 controls first, preserving the pinned target
   version and grading rules.
2. If the Codex adapter is safely installed, authenticated, budgeted, and
   boundary-tested, execute matched Codex/GPT-6 Sol trials at equivalent
   assistance levels; use at least three fresh repetitions for comparisons
   where resources permit.
3. Measure verified solves, *agent-authored* solves, precision, success
   frequency by challenge, tool-call reliability, wall time, requests,
   tokens and estimated cost. Report any mismatch in budgets or access.
4. Run Daybreak source-audit checks separately when approved and feasible,
   reporting validated findings and artifacts, not Juice Shop solve counts.
5. Attribute score changes to model/harness vs Spidertron revisions via
   paired controls. Prioritize engine improvements that transfer across
   weaker Qwen4 and stronger Codex configurations; never optimize the
   grader or hardcode Juice Shop solutions.
6. Update `JUICEBENCH-RESULTS.md` and `JUICEBENCH-NEXT.md`, including
   explicit `not available`, `not executed` or `noncomparable` states.
   Re-test after subsequent improvements rather than treating a successful
   Codex run as a one-time achievement.

This extends the ongoing self-improvement objective; it does **not** authorize
unbounded token spending or persistent background work without an actual
configured, bounded job runner.
