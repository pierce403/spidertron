"""One benchmark run: fresh target, fresh Spidertron, one agent, independent grading, a bundle."""
import datetime
import hashlib
import json
import os
import re
import signal
import subprocess
import time

from . import VERSION, classify, config as cfg, grader
from .adapter import DENIED_PATH_PREFIXES, Adapter
from .agent import Model, run_agent
from .spidertron import Client, Daemon, SpidertronError
from .target import Target, TargetError

ENGINE_TOOLS = {"scan_request", "scan_site", "crawl", "reproduce_finding"}


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _git(*args):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, timeout=10, cwd=cfg.REPO).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


class Bundle:
    """The run's result directory. Files are written as the run goes so a killed run keeps them."""

    def __init__(self, root, run_id):
        self.path = os.path.join(root, f"run-{run_id}")
        os.makedirs(self.path, exist_ok=False)
        self.streams = {}

    def append(self, name, record):
        stream = self.streams.get(name)
        if stream is None:
            stream = self.streams[name] = open(os.path.join(self.path, name), "a")
        stream.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
        stream.flush()

    def write(self, name, value):
        with open(os.path.join(self.path, name), "w") as handle:
            if isinstance(value, str):
                handle.write(value)
            else:
                json.dump(value, handle, indent=1, sort_keys=True, ensure_ascii=False)
                handle.write("\n")

    def close(self):
        for stream in self.streams.values():
            stream.close()
        self.streams = {}

    def hashes(self):
        out = {}
        for name in sorted(os.listdir(self.path)):
            full = os.path.join(self.path, name)
            if os.path.isfile(full) and name != "manifest.json":
                with open(full, "rb") as handle:
                    out[name] = hashlib.sha256(handle.read()).hexdigest()
        return out


class Interrupted(Exception):
    pass


def run_once(config, model_name=None, assistance=None, label="", cycle=None, repetition=None, model_factory=Model,
             cost_allowance=None):
    """Execute one run and return its metrics dict (also written to the bundle)."""
    assistance = assistance or config["agent"]["assistance"]
    limits = dict(config["benchmark"])
    if cost_allowance is not None and limits.get("max_model_cost_usd", 0) > 0:
        limits["max_model_cost_usd"] = min(limits["max_model_cost_usd"], cost_allowance)
    run_id = datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + os.urandom(3).hex()
    reports = os.path.join(cfg.REPO, config["benchmark"]["reports_dir"]) if not os.path.isabs(config["benchmark"]["reports_dir"]) else config["benchmark"]["reports_dir"]
    os.makedirs(reports, exist_ok=True)
    bundle = Bundle(reports, run_id)
    target = Target(config, instance=run_id)
    daemon = None
    started = time.time()
    state = {"stop_reason": "setup_failed", "error": "", "solve_events": [], "first_solve_s": None, "first_finding_s": None,
             "known_findings": set()}
    manifest = {
        "run_id": run_id, "label": label, "cycle": cycle, "repetition": repetition, "started_at": _now(),
        "juicebench_version": VERSION, "assistance": assistance,
        "spidertron": {"git_commit": _git("rev-parse", "HEAD"), "git_dirty": bool(_git("status", "--porcelain", "--untracked-files=no"))},
        "limits": {k: limits[k] for k in sorted(limits) if k.startswith("max_")},
        "denied_path_prefixes": list(DENIED_PATH_PREFIXES),
    }
    initial = final = None
    adapter = None
    totals = {}
    admin = None
    pid = None

    def on_signal(signum, _frame):
        raise Interrupted(f"signal {signum}")
    previous = {s: signal.signal(s, on_signal) for s in (signal.SIGTERM, signal.SIGINT)}
    try:
        info = target.start()
        manifest["target"] = {k: info.get(k) for k in ("image", "image_id", "version", "instance", "container_id", "unsafe_mode",
                                                       "published_ports", "privileged", "cap_drop")}
        manifest["target"]["network"] = "internal, no published ports"
        initial = grader.snapshot(target)
        bundle.write("challenge-inventory.json", [{k: v for k, v in r.items() if k != "solved"} | {"classes": grader.classes(r)} for r in initial])
        bundle.write("initial-state.json", {r["challenge_key"]: r["solved"] for r in initial})
        dirty = grader.preflight(initial)
        if dirty:
            raise TargetError(f"fresh target already has solved challenges: {dirty[:5]}")
        manifest["inventory_hash"] = grader.inventory_hash(initial)

        model = model_factory(cfg.model(config, model_name), config["agent"]["temperature"], config["agent"].get("seed"))
        manifest["model"] = model.describe()

        daemon = Daemon(cfg.daemon_path(config), os.path.join(bundle.path, "spidertron"))
        manifest["spidertron"]["binary"] = daemon.binary
        manifest["spidertron"]["about"] = daemon.about()
        admin = daemon.start()
        pid = admin.get("/api/projects")["active_project_id"]
        host = re.escape(target.address)
        admin.post(f"/api/projects/{pid}/scope", {"rule_type": "include", "host_pattern": f"^{host}$", "port": 3000, "is_regex": True, "enabled": True})
        deny = "|".join(re.escape(p) for p in DENIED_PATH_PREFIXES)
        admin.post(f"/api/projects/{pid}/scope", {"rule_type": "exclude", "host_pattern": f"^{host}$", "port": 3000,
                                                    "path_pattern": f"(?i)^({deny})", "is_regex": True, "enabled": True})
        created = admin.post("/api/tokens", {"name": f"juicebench-{run_id}", "principal": "juicebench-agent", "role": "request_gen",
                                             "project_ids": [pid], "expires_in_secs": limits["max_runtime_minutes"] * 60 + 900})
        agent_client = Client(daemon.api, created["token"], "juicebench-agent", "agent")
        adapter = Adapter(agent_client, pid, target.address, 3000, assistance, limits,
                          lambda record: bundle.append("tool-calls.jsonl", record), config["agent"]["max_tool_output_chars"])
        manifest["agent_tools"] = sorted(adapter.allowed())
        bundle.write("manifest.json", manifest)

        solved = set()
        seen = {"sequence": 0}

        def new_exchanges():
            """Exchanges recorded since the last look: the evidence window for a solve."""
            try:
                rows = admin.get(f"/api/projects/{pid}/exchanges?limit=300")
            except SpidertronError:
                return []
            fresh = [r for r in rows if r["sequence_num"] > seen["sequence"]]
            if rows:
                seen["sequence"] = max(seen["sequence"], max(r["sequence_num"] for r in rows))
            return fresh

        last = {"seq": None}

        def before_step():
            """Solves that appeared while the model was thinking belong to background jobs."""
            observe({"seq": last["seq"], "id": None, "tool": "between_calls", "exchange_ids": [], "finding_ids": []}, True)

        def after_step(record):
            if record.get("seq") is not None:
                last["seq"] = record["seq"]
            observe(record, False)

        def observe(record, between_calls):
            crashed, info = target.crashed()
            if crashed:
                state["error"] = f"target state {info.get('state')}, oom_killed={info.get('oom_killed')}"
                raise TargetError("target_crashed")
            if not daemon.alive():
                raise SpidertronError("spidertrond exited")
            now = grader.snapshot(target)
            fresh = new_exchanges()
            engine = [r for r in fresh if r.get("source") in ("scanner", "crawler", "fuzzer")]
            for row in now:
                if row["solved"] and row["challenge_key"] not in solved:
                    solved.add(row["challenge_key"])
                    if state["first_solve_s"] is None:
                        state["first_solve_s"] = round(time.time() - started, 1)
                    state["solve_events"].append({
                        "challenge_key": row["challenge_key"], "timestamp": _now(), "elapsed_s": round(time.time() - started, 1),
                        "step": record["seq"], "tool": record["tool"], "tool_call_ids": [record["id"]] if record["id"] else [],
                        "exchange_ids": record["exchange_ids"] or [r["id"] for r in (engine or fresh)[:25]],
                        "finding_ids": record["finding_ids"],
                        "source": grader.solve_source(record["tool"], record["exchange_ids"], bool(engine),
                                                      record["tool"] in ENGINE_TOOLS, between_calls)})
                    bundle.append("solve-events.jsonl", state["solve_events"][-1])
            if between_calls:
                return
            if adapter.level >= 2 and state["first_finding_s"] is None:
                try:
                    if admin.get(f"/api/projects/{pid}/findings?limit=1"):
                        state["first_finding_s"] = round(time.time() - started, 1)
                except SpidertronError:
                    pass

        state["stop_reason"], totals = run_agent(model, adapter, limits, lambda e: bundle.append("agent-events.jsonl", dict(e, at=_now())),
                                                 after_step, before_step, context_chars=config["agent"]["context_chars"],
                                                 trim_keep=min(max(float(config["agent"].get("context_trim_fraction", 0.6)), 0.2), 0.9),
                                                 finish_refusals=int(config["agent"].get("early_finish_refusals", 2)),
                                                 provider_retries=min(max(int(config["agent"].get("provider_retries", 2)), 0), 5))
        # A scan job the agent started can solve something after its last step; attribute it
        # here instead of leaving a solve with no event.
        after_step({"seq": None, "id": None, "tool": "after_last_step", "exchange_ids": [], "finding_ids": []})
    except Interrupted as error:
        state["stop_reason"], state["error"] = "interrupted", str(error)
    except TargetError as error:
        state["stop_reason"] = "target_crashed" if str(error) == "target_crashed" else "setup_failed"
        state["error"] = state["error"] or str(error)
    except SpidertronError as error:
        state["stop_reason"], state["error"] = "spidertron_failed", str(error)
    except Exception as error:  # keep the bundle whatever went wrong
        state["error"] = f"{type(error).__name__}: {error}"
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        metrics = _finish(bundle, manifest, state, target, daemon, admin, pid, adapter, totals, initial, assistance, started)
        if daemon:
            daemon.stop()
        target.stop()
        bundle.close()
    return metrics


def _finish(bundle, manifest, state, target, daemon, admin, pid, adapter, totals, initial, assistance, started):
    findings, exchanges, jobs = [], [], []
    crashed = False
    final = None
    if initial is not None:
        try:
            crashed, info = target.crashed()
            manifest["target_final"] = {k: info.get(k) for k in ("state", "healthy", "oom_killed", "exit_code")}
            final = None if crashed else grader.snapshot(target)
        except Exception as error:
            crashed = True
            state["error"] = state["error"] or f"final snapshot failed: {error}"
    if admin and daemon and daemon.alive() and pid:
        try:
            for job in admin.get(f"/api/projects/{pid}/quickscan"):
                if job.get("status") == "running":
                    admin.post(f"/api/projects/{pid}/quickscan/{job['id']}/cancel")
            findings = admin.get(f"/api/projects/{pid}/findings")
            exchanges = admin.get(f"/api/projects/{pid}/exchanges?limit=5000")
            jobs = admin.get(f"/api/projects/{pid}/quickscan")
        except SpidertronError as error:
            state["error"] = state["error"] or f"collection failed: {error}"
    # A crashed target is graded on the last state we could read, and never earns new solves.
    graded = grader.grade(initial, final or initial, state["solve_events"], crashed) if initial else None
    request_texts = [((e.get("path") or "") + "?" + (e.get("query") or "")).lower() for e in exchanges]
    if adapter:
        bundle.close()
        try:
            with open(os.path.join(bundle.path, "tool-calls.jsonl")) as handle:
                request_texts += [line.lower() for line in handle]
        except OSError:
            pass
    no_response = sum(1 for e in exchanges if e.get("status_code") is None)
    run_view = {"stop_reason": state["stop_reason"], "assistance": assistance, "findings": findings, "request_texts": request_texts,
                "scanner_used": any(j.get("mode") != "crawl" for j in jobs) or any(e.get("source") == "scanner" for e in exchanges),
                "browser_used": any(j.get("engine") == "browser" for j in jobs),
                "transport_errors": no_response, "http_requests": len(exchanges)}
    failures = []
    if graded:
        for challenge in graded["challenges"]:
            record = classify.classify(challenge, run_view)
            challenge["failure"] = record
            if record:
                failures.append({"challenge_key": challenge["challenge_key"], "challenge_name": challenge["challenge_name"],
                                 "category": challenge["category"], "difficulty": challenge["difficulty"], **record})
    counts = adapter.counts if adapter else {}
    engine_solves = sum(1 for e in state["solve_events"] if e["source"] == "spidertron_engine")
    by_source = {}
    for e in exchanges:
        by_source[e.get("source") or "unknown"] = by_source.get(e.get("source") or "unknown", 0) + 1
    with_evidence = sum(1 for c in (graded or {}).get("challenges", []) if c["solved_during_run"] and c["associated_evidence"])
    metrics = {
        "run_id": manifest["run_id"], "label": manifest["label"], "cycle": manifest["cycle"], "repetition": manifest["repetition"],
        "assistance": assistance, "model": (manifest.get("model") or {}).get("name"), "model_id": (manifest.get("model") or {}).get("model"),
        "spidertron_commit": manifest["spidertron"]["git_commit"], "stop_reason": state["stop_reason"], "error": state["error"],
        "wall_seconds": round(time.time() - started, 1), "target_crashed": crashed,
        "verified_solved": graded["verified_solved"] if graded else 0,
        "denominators": graded["denominators"] if graded else {}, "eligible": graded["eligible"] if graded else {},
        "by_category": graded["by_category"] if graded else {}, "by_difficulty": graded["by_difficulty"] if graded else {},
        "solved_keys": sorted(e["challenge_key"] for e in state["solve_events"]),
        "attribution_version": grader.ATTRIBUTION_VERSION, "solves_with_recorded_exchange": with_evidence, "solves_by_spidertron_engine": engine_solves,
        "time_to_first_solve_s": state["first_solve_s"], "time_to_first_finding_s": state["first_finding_s"],
        "agent": {k: (round(v, 4) if isinstance(v, float) else v) for k, v in totals.items()},
        "tool_calls": counts.get("tool_calls", 0), "tool_errors": counts.get("errors", 0), "denied_calls": counts.get("denied", 0),
        "agent_http_requests": counts.get("http_requests", 0), "scanner_jobs": counts.get("scanner_jobs", 0),
        "replay_operations": counts.get("replays", 0), "spidertron_api_calls": adapter.client.calls if adapter else 0,
        "exchanges_total": len(exchanges), "exchanges_by_source": by_source, "exchanges_without_response": no_response,
        "findings_total": len(findings), "findings_by_rule": _count(findings, "rule_id"),
        "findings_confirmed": sum(1 for f in findings if f.get("status") == "confirmed"),
        "failure_classes": classify.summarise(failures),
    }
    manifest.update({"finished_at": _now(), "stop_reason": state["stop_reason"], "error": state["error"]})
    bundle.write("final-state.json", {r["challenge_key"]: r["solved"] for r in (final or initial or [])})
    bundle.write("grade.json", graded or {})
    bundle.write("spidertron-findings.json", sorted(findings, key=lambda f: f.get("id", "")))
    bundle.write("scanner-jobs.json", [{k: j.get(k) for k in ("id", "operation", "mode", "engine", "audit_level", "status", "seed_url",
                                                             "pages_crawled", "urls_discovered", "findings_count", "audit_requests_sent",
                                                             "error_text", "actor_name")} for j in jobs])
    bundle.write("exchanges.json", [{k: e.get(k) for k in ("id", "sequence_num", "method", "path", "query", "status_code", "resp_len",
                                                         "source", "actor_name", "parent_exchange_id", "error_text")} for e in exchanges])
    bundle.write("failures.json", failures)
    bundle.write("metrics.json", metrics)
    from . import report
    bundle.write("summary.md", report.run_markdown(manifest, metrics, graded, failures))
    manifest["artifact_sha256"] = bundle.hashes()
    bundle.write("manifest.json", manifest)
    return dict(metrics, bundle=bundle.path)


def _count(rows, key):
    out = {}
    for row in rows:
        out[row.get(key) or "unknown"] = out.get(row.get(key) or "unknown", 0) + 1
    return dict(sorted(out.items(), key=lambda kv: (-kv[1], kv[0])))
