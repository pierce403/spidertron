# JuiceBench

An agent security benchmark for Spidertron. It starts a disposable OWASP Juice Shop, a fresh
`spidertrond`, and a tool-calling model that can touch the target only through Spidertron, then
grades the result from Juice Shop's own challenge state.

```bash
cargo build --bin spidertrond                       # the build under test
python3 -m unittest discover -s juicebench/tests -t .   # unit tests, no Docker or model needed
python3 -m juicebench smoke                         # real target + real spidertrond, no model
python3 -m juicebench engine-only                   # one site scan, no model: compares engine builds
python3 -m juicebench run --config my-models.toml --model small --assistance scanner
python3 -m juicebench iterate --config my-models.toml --model small --rounds 1 --repetitions 3
python3 -m juicebench matrix --config my-models.toml --model small --repetitions 3
python3 -m juicebench report                        # development-round ledger
```

Needs Python 3.11+, Docker, and a built `spidertrond`. No Python packages. Design, safety
rules and metric definitions are in [`docs/JUICEBENCH.md`](../docs/JUICEBENCH.md); measured
results are in [`docs/JUICEBENCH-RESULTS.md`](../docs/JUICEBENCH-RESULTS.md).


## Optional Codex and Daybreak evaluation

```bash
python3 -m juicebench provider-check  # read-only local CLI checks; no auth or model calls
```

Codex/GPT-6 Sol benchmark execution requires a **new isolated agent adapter**
that routes every target interaction through the existing Spidertron tools. The
provider check does not implement that adapter or establish model entitlement.
Codex Security/Daybreak source scans are a separate audit track, not directly
comparable with black-box Juice Shop solves. See
[the evaluation contract](../docs/JUICEBENCH.md#codex-and-daybreak-evaluation-track-planned-preflight-implemented).
