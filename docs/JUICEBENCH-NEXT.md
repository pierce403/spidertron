# JuiceBench checkpoint and next actions

A development agent resuming this work should read this file, then
[JUICEBENCH-RESULTS.md](JUICEBENCH-RESULTS.md) for measured numbers and
[JUICEBENCH.md](JUICEBENCH.md) for design. Everything here is observed state, not intent.

## State on 2026-12-06

- **Best verified score:** 3 of 74 eligible challenges (safe mode, Juice Shop 20.5.0), in
  every configuration run so far. All three solves were caused by Spidertron's own crawl and
  audit traffic. **No agent-authored solve has been recorded yet.**
- **Primary model:** Qwen4-35B-A3B (`qwen4:35b-a3b`, the default q4_K_M build, 36 GB) through a
  user-level Ollama 0.40.21 on `127.0.0.1:11435`. Being downloaded when this file was
  written; **no Qwen4 run exists yet.**
- **Hardware:** Framework laptop, Intel Core Ultra 7 165H (16 cores, 22 threads), 91 GiB RAM,
  Intel Arc integrated graphics only. Inference is CPU-only.
- **Tool calling:** the earlier stalls were mostly the old Ollama 0.6.2. On 0.40.21 the 3B
  model (`qwen2.5:3b`) made 19 tool calls in one 25-step run in a sensible order and
  reproduced the SQL error by hand, then stalled on prose. The agent loop now recovers text
  tool calls, drops unknown arguments, refuses a third identical call, and counts each
  failure mode in `metrics.json` under `agent`.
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

1. Finish the Qwen4 pull; record quantization, load time, memory, prompt and generation
   speed; prove multi-step tool calling with a short run (25 steps).
2. Baseline: Qwen4, assistance `scanner`, then `confirmed`, on the daemon built from
   `59574f6` (saved as `spidertrond-59574f6`), before any newer engine change is used.
3. Apply the prepared adapter change that serves `list_endpoints` from
   `GET .../surface/agent`, and measure it against the baseline.
4. Read the baseline's failures and pick the next engine change from them.

## Engine changes made for the benchmark so far

| Change | Commit | Measured effect |
|---|---|---|
| Script endpoint extraction (4 MiB, template literals) | `077ddc1` | none on its own |
| Scripts never parsed as HTML | `7faed23` | API routes requested 0 → 40; first SQL lead |
| Agent findings view | `7faed23`, `cec95b5` | used by the 3B model on the new Ollama; score effect unmeasured |
| Application map (`surface/agent`), catch-all documents read once | pending push | unmeasured |

## Known blockers and failed experiments

- Hosted models: none usable (no valid key or credit). Not needed now; inference is local.
- `qwen2.5:3b` on Ollama 0.6.2: stalled in every run; do not use that backend.
- Larger local models on the old Ollama (24B): about 2 tokens per second, unusable.
- Category-level failure classes are coarse; per-challenge diagnosis needs a model that acts.
