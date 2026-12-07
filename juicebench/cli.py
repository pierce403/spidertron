"""juicebench command line. Run as `python3 -m juicebench` from the repository root."""
import argparse
import json
import os
import subprocess
import sys

from . import VERSION, config as cfg, grader, report
from .experiment import Experiment
from .run import run_once
from .target import Target, TargetError, verify_unsafe_isolation

LEDGER = "iterations.json"


def _config(args):
    return cfg.load(args.config or [], args.set or [])


def _reports(config):
    path = config["benchmark"]["reports_dir"]
    return path if os.path.isabs(path) else os.path.join(cfg.REPO, path)


def cmd_target(args):
    config = _config(args)
    target = Target(config, instance=args.instance)
    if args.action == "start":
        info = target.start()
    elif args.action == "reset":
        info = target.reset()
    elif args.action == "stop":
        target.stop()
        info = {"state": "absent"}
    else:
        info = target.status()
    if info.get("healthy"):
        rows = grader.snapshot(target)
        info["challenges"] = {"inventoried": len(rows), "available": sum(r["available"] for r in rows),
                              "disabled": sum(not r["available"] for r in rows), "solved": sum(r["solved"] for r in rows),
                              "inventory_hash": grader.inventory_hash(rows)}
    print(json.dumps(info, indent=1))
    return 0


def cmd_run(args):
    config = _config(args)
    metrics = run_once(config, model_name=args.model, assistance=args.assistance, label=args.label or "")
    with open(os.path.join(metrics["bundle"], "report.html"), "w") as handle:
        handle.write(report.run_html(metrics["bundle"]))
    print(report.terminal_summary(metrics))
    return 0 if metrics["stop_reason"] not in ("setup_failed", "spidertron_failed") else 1


def cmd_engine_only(args):
    """One site scan with no model, to compare engine builds without model variance."""
    from . import engine_only
    config = _config(args)
    config["models"]["engine-only"] = {"base_url": "none", "model": "none", "input_usd_per_mtok": 0.0, "output_usd_per_mtok": 0.0}
    model = type("EngineOnly", (engine_only.EngineOnlyModel,), {"audit_level": args.audit_level})
    metrics = run_once(config, model_name="engine-only", assistance="scanner",
                       label=args.label or f"engine-only-{args.audit_level}", model_factory=model)
    print(report.terminal_summary(metrics))
    return 0 if metrics["stop_reason"] == "agent_finished" else 1


def cmd_smoke(args):
    """Model-free end-to-end check against a real target and a real spidertrond."""
    from . import smoke
    config = _config(args)
    config["benchmark"]["max_model_cost_usd"] = 0
    # The script ends with one deliberate finish; declining it would only make the script repeat itself.
    config["agent"]["early_finish_refusals"] = 0
    config["models"]["scripted"] = {"base_url": "none", "model": "juicebench-smoke-script"}
    metrics = run_once(config, model_name="scripted", assistance="confirmed", label="smoke", model_factory=smoke.ScriptedModel)
    print(report.terminal_summary(metrics))
    problems = smoke.check(metrics)
    for problem in problems:
        print("FAIL:", problem)
    print("smoke passed" if not problems else f"smoke failed ({len(problems)} problem(s))")
    return 0 if not problems else 1


def cmd_matrix(args):
    """Assistance ablation: the same model and budgets at each assistance level."""
    config = _config(args)
    experiment = Experiment(config, " ".join(sys.argv[1:]))
    repetitions = args.repetitions or config["benchmark"]["repetitions"]
    for model in args.model or [config["agent"]["model"]]:
        for level in args.assistance or cfg.ASSISTANCE_LEVELS:
            if not experiment.group(f"{model}/{level}", repetitions, model_name=model, assistance=level):
                break
    data = experiment.finish()
    print(report.experiment_markdown(data))
    print(f"report: {os.path.join(experiment.dir, 'report.html')}")
    return 0


def cmd_iterate(args):
    """Development rounds. Each round benchmarks the Spidertron build that is current when it starts,
    records it in the ledger, and prints the ranked failure analysis to work from. `--between` runs a
    command (for example a rebuild) between rounds; without it the same build is measured again."""
    config = _config(args)
    rounds = args.rounds or config["benchmark"]["development_rounds"]
    repetitions = args.repetitions or config["benchmark"]["repetitions"]
    experiment = Experiment(config, " ".join(sys.argv[1:]))
    ledger_path = os.path.join(_reports(config), LEDGER)
    ledger = json.load(open(ledger_path)) if os.path.exists(ledger_path) else []
    for index in range(rounds):
        number = (ledger[-1]["round"] + 1) if ledger else 1
        label = args.label or f"round-{number}"
        keep_going = experiment.group(label, repetitions, cycle=number, model_name=args.model, assistance=args.assistance)
        group = experiment.data["groups"][-1]
        ledger.append({"round": number, "label": label, "experiment": experiment.id, "spidertron_commit": group["spidertron_commit"],
                       "model": args.model or config["agent"]["model"], "assistance": args.assistance or config["agent"]["assistance"],
                       "aggregate": group["aggregate"], "failure_ranking": rank_failures(group["runs"])})
        with open(ledger_path, "w") as handle:
            json.dump(ledger, handle, indent=1, sort_keys=True)
        print(ranking_markdown(ledger[-1]))
        if not keep_going:
            break
        if index + 1 < rounds and args.between:
            code = subprocess.run(args.between, shell=True, cwd=cfg.REPO).returncode
            if code != 0:
                experiment.data["stop_reason"] = f"between-round command failed ({code})"
                break
    data = experiment.finish()
    print(report.experiment_markdown(data))
    print(ledger_markdown(ledger))
    return 0


def rank_failures(runs):
    """Failure classes and categories ranked by how many unsolved challenges they cover, averaged over runs."""
    classes, pairs = {}, {}
    graded = 0
    for run in runs:
        path = os.path.join(run.get("bundle", ""), "failures.json")
        if not os.path.exists(path):
            continue
        graded += 1
        for failure in json.load(open(path)):
            classes[failure["class"]] = classes.get(failure["class"], 0) + 1
            key = f"{failure['class']} / {failure['category']}"
            pairs[key] = pairs.get(key, 0) + 1
    scale = max(graded, 1)
    top = lambda d: [{"name": k, "challenges_per_run": round(v / scale, 1)} for k, v in sorted(d.items(), key=lambda kv: (-kv[1], kv[0]))]
    return {"runs": graded, "classes": top(classes), "class_by_category": top(pairs)[:15]}


def ranking_markdown(entry):
    lines = [f"\n## Round {entry['round']} failure ranking ({entry['failure_ranking']['runs']} graded runs)", "",
             "| Failure class / category | Unsolved challenges per run |", "|---|---|"]
    lines += [f"| {row['name']} | {row['challenges_per_run']} |" for row in entry["failure_ranking"]["class_by_category"]]
    return "\n".join(lines)


def ledger_markdown(ledger):
    lines = ["\n## Development rounds", "", "| Round | Spidertron | Model | Assistance | Graded runs | Solved mean (best/worst) | Eligible rate |", "|---|---|---|---|---|---|---|"]
    for entry in ledger:
        a = entry["aggregate"]
        if a.get("graded_runs"):
            lines.append(f"| {entry['round']} ({entry['label']}) | `{entry['spidertron_commit'][:10]}` | {entry['model']} | {entry['assistance']} | {a['graded_runs']}/{a['runs']} | {a['solved_mean']} ({a['solved_best']}/{a['solved_worst']}) of {a['eligible_total']} | {a['rate_mean']:.3f} |")
        else:
            lines.append(f"| {entry['round']} ({entry['label']}) | `{entry['spidertron_commit'][:10]}` | {entry['model']} | {entry['assistance']} | 0/{a.get('runs', 0)} | not graded | - |")
    return "\n".join(lines)


def cmd_report(args):
    config = _config(args)
    if args.path and os.path.exists(os.path.join(args.path, "metrics.json")):
        out = os.path.join(args.path, "report.html")
        with open(out, "w") as handle:
            handle.write(report.run_html(args.path))
        print(open(os.path.join(args.path, "summary.md")).read())
        print(f"report: {out}")
        return 0
    ledger_path = os.path.join(_reports(config), LEDGER)
    if not os.path.exists(ledger_path):
        print("no development rounds recorded yet")
        return 1
    print(ledger_markdown(json.load(open(ledger_path))))
    return 0


def cmd_provider_check(args):
    """Read-only availability check; no model invocation or paid scans."""
    from .provider_check import probe
    print(json.dumps(probe(), indent=2, sort_keys=True))
    return 0


def cmd_verify_isolation(args):
    failures = verify_unsafe_isolation()
    for failure in failures:
        print("FAIL:", failure)
    print("unsafe mode may run" if not failures else "unsafe mode is refused on this machine")
    return 0 if not failures else 1


def main(argv=None):
    parser = argparse.ArgumentParser(prog="juicebench", description=f"JuiceBench {VERSION}: agent security benchmark for Spidertron")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", action="append", help="extra TOML file (repeatable), e.g. your models file")
    common.add_argument("--set", action="append", metavar="SECTION.KEY=VALUE", help="override one setting")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("target", parents=[common], help="start, stop, reset or inspect the Juice Shop target")
    p.add_argument("action", choices=["start", "stop", "reset", "status"])
    p.add_argument("--instance", default="manual")
    p.set_defaults(func=cmd_target)
    run_args = argparse.ArgumentParser(add_help=False)
    run_args.add_argument("--assistance", choices=cfg.ASSISTANCE_LEVELS)
    run_args.add_argument("--label")
    p = sub.add_parser("run", parents=[common, run_args], help="one benchmark run")
    p.add_argument("--model")
    p.set_defaults(func=cmd_run)
    p = sub.add_parser("iterate", parents=[common, run_args], help="development rounds with a ledger and failure ranking")
    p.add_argument("--model")
    p.add_argument("--rounds", type=int)
    p.add_argument("--repetitions", type=int)
    p.add_argument("--between", help="shell command to run between rounds, e.g. a rebuild")
    p.set_defaults(func=cmd_iterate)
    p = sub.add_parser("matrix", parents=[common], help="assistance and model ablation under one budget")
    p.add_argument("--model", action="append")
    p.add_argument("--assistance", action="append", choices=cfg.ASSISTANCE_LEVELS)
    p.add_argument("--repetitions", type=int)
    p.set_defaults(func=cmd_matrix)
    p = sub.add_parser("engine-only", parents=[common], help="one site scan with no model, for comparing engine builds")
    p.add_argument("--audit-level", default="basic_active", choices=["passive", "basic_active", "extended_active"])
    p.add_argument("--label", default="")
    p.set_defaults(func=cmd_engine_only)
    p = sub.add_parser("smoke", parents=[common], help="model-free end-to-end check (target, Spidertron, boundary, grader)")
    p.set_defaults(func=cmd_smoke)
    p = sub.add_parser("report", parents=[common], help="render a run bundle, or show the development ledger")
    p.add_argument("path", nargs="?")
    p.set_defaults(func=cmd_report)
    p = sub.add_parser("provider-check", help="inspect optional Codex/Daybreak CLI prerequisites without running scans")
    p.set_defaults(func=cmd_provider_check)
    p = sub.add_parser("verify-isolation", help="check whether unsafe mode is allowed on this machine")
    p.set_defaults(func=cmd_verify_isolation)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError, TargetError) as error:
        print(f"juicebench: {error}", file=sys.stderr)
        return 2
