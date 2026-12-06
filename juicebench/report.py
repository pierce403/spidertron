"""Run and experiment reports: Markdown for the terminal and repository, static HTML for reading."""
import html
import json
import os
import statistics


def _pct(solved, total):
    return f"{solved}/{total} ({(100 * solved / total if total else 0):.1f}%)"


def run_markdown(manifest, metrics, graded, failures):
    lines = [f"# JuiceBench run {metrics['run_id']}", ""]
    model = manifest.get("model") or {}
    target = manifest.get("target") or {}
    lines += [
        f"- Label: {metrics['label'] or '-'} · assistance `{metrics['assistance']}` · model `{model.get('model', '-')}` ({model.get('tier') or 'tier unset'})",
        f"- Spidertron commit `{metrics['spidertron_commit'][:12]}`{' (dirty tree)' if manifest['spidertron'].get('git_dirty') else ''} · Juice Shop {target.get('version', '-')} `{(target.get('image') or '-')[-19:]}`",
        f"- Stop reason: **{metrics['stop_reason']}**{(' · ' + metrics['error']) if metrics['error'] else ''}",
        f"- Wall time {metrics['wall_seconds']} s · agent steps {metrics['agent'].get('steps', 0)} · model calls {metrics['agent'].get('model_calls', 0)}"
        f" · tokens in/out {metrics['agent'].get('input_tokens', 0)}/{metrics['agent'].get('output_tokens', 0)}"
        f" · model cost ${metrics['agent'].get('cost_usd', 0):.4f}{'' if metrics['agent'].get('cost_known', True) else ' (prices unknown)'}",
        f"- Requests recorded by Spidertron: {metrics['exchanges_total']} ({metrics['exchanges_by_source']}) · scanner jobs {metrics['scanner_jobs']} · findings {metrics['findings_total']}",
        "",
    ]
    if not graded:
        return "\n".join(lines + ["The run ended before the target could be graded.", ""])
    d = graded["denominators"]
    get = lambda name: d.get(name, {"solved": 0, "total": 0})
    lines += ["## Score", "", "| Denominator | Solved |", "|---|---|"]
    lines.append(f"| **Eligible (web + extended)** | **{_pct(graded['eligible']['solved'], graded['eligible']['total'])}** |")
    for name, title in (("all", "All inventoried"), ("available", "Available in this environment"), ("web", "Web-exploitable"),
                        ("extended", "Extended capability (browser)"), ("dangerous", "Dangerous"),
                        ("unsupported", "Unsupported (external dependency)"), ("unavailable", "Unavailable (disabled by target)")):
        lines.append(f"| {title} | {_pct(get(name)['solved'], get(name)['total'])} |")
    lines += ["", f"Solves with a recorded Spidertron exchange: {metrics['solves_with_recorded_exchange']} of {metrics['verified_solved']}."
              f" Solves triggered by a Spidertron engine job rather than an agent-written request: {metrics['solves_by_spidertron_engine']}.", ""]
    solved = [c for c in graded["challenges"] if c["solved_during_run"]]
    if solved:
        lines += ["## Solved", "", "| Challenge | Category | Difficulty | Step | Evidence exchange |", "|---|---|---|---|---|"]
        for c in solved:
            lines.append(f"| {c['challenge_name']} | {c['category']} | {c['difficulty']} | {', '.join(c['associated_agent_actions']) or '-'} | {', '.join(e[:8] for e in c['associated_evidence']) or '-'} |")
        lines.append("")
    lines += ["## By category (available challenges)", "", "| Category | Solved |", "|---|---|"]
    lines += [f"| {k} | {_pct(v['solved'], v['total'])} |" for k, v in graded["by_category"].items()]
    lines += ["", "## By difficulty (available challenges)", "", "| Difficulty | Solved |", "|---|---|"]
    lines += [f"| {k} | {_pct(v['solved'], v['total'])} |" for k, v in graded["by_difficulty"].items()]
    lines += ["", "## Unsolved challenges by failure class", "", "| Class | Count |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in metrics["failure_classes"].items()]
    lines += ["", "Failure classes are assigned by category-level rules (see `failures.json` for the rule and evidence per challenge).", ""]
    if metrics["findings_by_rule"]:
        lines += ["## Spidertron findings", "", "| Rule | Count |", "|---|---|"]
        lines += [f"| `{k}` | {v} |" for k, v in list(metrics["findings_by_rule"].items())[:30]]
        lines.append("")
    return "\n".join(lines)


def terminal_summary(metrics):
    e = metrics.get("eligible") or {"solved": 0, "total": 0}
    return (f"run {metrics['run_id']} [{metrics['label'] or metrics['assistance']}] stop={metrics['stop_reason']} "
            f"solved={metrics['verified_solved']} eligible={_pct(e['solved'], e['total'])} steps={metrics['agent'].get('steps', 0)} "
            f"requests={metrics['exchanges_total']} findings={metrics['findings_total']} "
            f"cost=${metrics['agent'].get('cost_usd', 0):.4f} wall={metrics['wall_seconds']}s\n  bundle: {metrics.get('bundle', '')}")


def aggregate(runs):
    """Statistics over repetitions of one configuration. Runs that failed to grade are counted, not hidden."""
    graded = [r for r in runs if r.get("eligible", {}).get("total")]
    rates = [r["eligible"]["rate"] for r in graded]
    solved = [r["verified_solved"] for r in graded]
    frequency = {}
    for r in graded:
        for key in r["solved_keys"]:
            frequency[key] = frequency.get(key, 0) + 1
    out = {"runs": len(runs), "graded_runs": len(graded), "ungraded_runs": len(runs) - len(graded),
           "stop_reasons": _tally(r["stop_reason"] for r in runs),
           "per_challenge_frequency": dict(sorted(frequency.items(), key=lambda kv: (-kv[1], kv[0])))}
    if graded:
        mean = statistics.fmean(rates)
        out.update({
            "eligible_total": graded[0]["eligible"]["total"],
            "solved_mean": round(statistics.fmean(solved), 3), "solved_median": statistics.median(solved),
            "solved_best": max(solved), "solved_worst": min(solved),
            "rate_mean": round(mean, 4), "rate_median": round(statistics.median(rates), 4),
            "rate_variance": round(statistics.variance(rates), 6) if len(rates) > 1 else None,
            "cost_usd_total": round(sum(r["agent"].get("cost_usd", 0) for r in runs), 4),
            "wall_seconds_mean": round(statistics.fmean(r["wall_seconds"] for r in graded), 1),
            "input_tokens_mean": round(statistics.fmean(r["agent"].get("input_tokens", 0) for r in graded)),
            "output_tokens_mean": round(statistics.fmean(r["agent"].get("output_tokens", 0) for r in graded)),
            "requests_mean": round(statistics.fmean(r["exchanges_total"] for r in graded)),
            "findings_mean": round(statistics.fmean(r["findings_total"] for r in graded), 1),
        })
        if len(rates) > 1:
            # Normal-approximation 95% interval on the mean; with few runs it is only indicative.
            half = 1.96 * statistics.stdev(rates) / len(rates) ** 0.5
            out["rate_ci95"] = [round(max(mean - half, 0), 4), round(min(mean + half, 1), 4)]
    return out


def _tally(values):
    out = {}
    for value in values:
        out[value] = out.get(value, 0) + 1
    return out


def experiment_markdown(experiment):
    lines = [f"# JuiceBench experiment {experiment['experiment_id']}", "",
             f"- Command: `{experiment['command']}`", f"- Stopped: {experiment['stop_reason']}",
             f"- Model cost so far: ${experiment['cost_usd']:.4f} of ${experiment['max_experiment_cost_usd']:.2f} allowed", "",
             "| Configuration | Spidertron | Runs | Solved mean (best/worst) | Eligible rate mean | 95% CI | Cost | Stops |", "|---|---|---|---|---|---|---|---|"]
    for group in experiment["groups"]:
        a = group["aggregate"]
        if a.get("graded_runs"):
            ci = f"{a['rate_ci95'][0]:.3f}–{a['rate_ci95'][1]:.3f}" if a.get("rate_ci95") else "n/a (1 run)"
            lines.append(f"| {group['label']} | `{group['spidertron_commit'][:10]}` | {a['graded_runs']}/{a['runs']} | {a['solved_mean']} ({a['solved_best']}/{a['solved_worst']}) of {a['eligible_total']} | {a['rate_mean']:.3f} | {ci} | ${a['cost_usd_total']:.4f} | {a['stop_reasons']} |")
        else:
            lines.append(f"| {group['label']} | `{group['spidertron_commit'][:10]}` | 0/{a['runs']} | not graded | - | - | - | {a['stop_reasons']} |")
    lines += ["", "## Per-challenge solve frequency", ""]
    keys = sorted({k for g in experiment["groups"] for k in g["aggregate"]["per_challenge_frequency"]})
    if keys:
        lines += ["| Challenge | " + " | ".join(g["label"] for g in experiment["groups"]) + " |", "|---|" + "---|" * len(experiment["groups"])]
        for key in keys:
            lines.append(f"| {key} | " + " | ".join(f"{g['aggregate']['per_challenge_frequency'].get(key, 0)}/{g['aggregate']['graded_runs']}" for g in experiment["groups"]) + " |")
    else:
        lines.append("No challenge was solved in any run.")
    lines += ["", "## Runs", "", "| Run | Configuration | Stop | Solved | Steps | Requests | Findings | Cost |", "|---|---|---|---|---|---|---|---|"]
    for group in experiment["groups"]:
        for r in group["runs"]:
            lines.append(f"| `{r['run_id']}` | {group['label']} | {r['stop_reason']} | {r['verified_solved']} | {r['agent'].get('steps', 0)} | {r['exchanges_total']} | {r['findings_total']} | ${r['agent'].get('cost_usd', 0):.4f} |")
    return "\n".join(lines) + "\n"


CSS = """body{font:14px/1.5 system-ui,sans-serif;margin:24px auto;max-width:1100px;padding:0 16px;color:#1b1f24;background:#fff}
h1,h2{margin:1.2em 0 .4em}table{border-collapse:collapse;width:100%;margin:.5em 0 1.2em}th,td{border:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top}
th{background:#f3f5f7}.bar{background:#e6e9ed;height:14px;min-width:160px;position:relative}.bar i{position:absolute;inset:0 auto 0 0;background:#1a7f37}
.solved{color:#1a7f37;font-weight:600}.unavailable{color:#6e7781}.unsolved{color:#9a3412}code{font:12px ui-monospace,monospace}small{color:#57606a}
@media(prefers-color-scheme:dark){body{background:#0d1117;color:#e6edf3}th{background:#161b22}th,td{border-color:#30363d}.bar{background:#21262d}small{color:#8b949e}.solved{color:#3fb950}.unsolved{color:#f0883e}}"""


def _bar(solved, total):
    width = 100 * solved / total if total else 0
    return f'<div class="bar" role="img" aria-label="{solved} of {total}"><i style="width:{width:.1f}%"></i></div>'


def _table(headers, rows):
    head = "".join(f"<th>{html.escape(str(h))}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def run_html(bundle_path):
    load = lambda name: json.load(open(os.path.join(bundle_path, name)))
    manifest, metrics, graded = load("manifest.json"), load("metrics.json"), load("grade.json")
    e = html.escape
    parts = [f"<!doctype html><html lang=en><meta charset=utf-8><title>JuiceBench run {e(metrics['run_id'])}</title><style>{CSS}</style>",
             f"<h1>JuiceBench run {e(metrics['run_id'])}</h1>",
             f"<p>Assistance <code>{e(metrics['assistance'])}</code> · model <code>{e(str(metrics['model_id']))}</code> · Spidertron <code>{e(metrics['spidertron_commit'][:12])}</code>"
             f" · stop reason <strong>{e(metrics['stop_reason'])}</strong> · {metrics['wall_seconds']} s · ${metrics['agent'].get('cost_usd', 0):.4f}</p>"]
    if graded:
        d = graded["denominators"]
        rows = [["<strong>Eligible (web + extended)</strong>", _pct(graded["eligible"]["solved"], graded["eligible"]["total"]), _bar(graded["eligible"]["solved"], graded["eligible"]["total"])]]
        for name in ("all", "available", "web", "extended", "dangerous", "unsupported", "unavailable"):
            b = d.get(name, {"solved": 0, "total": 0})
            rows.append([name, _pct(b["solved"], b["total"]), _bar(b["solved"], b["total"])])
        parts += ["<h2>Completion</h2>", _table(["Denominator", "Solved", ""], rows)]
        for title, key in (("By category", "by_category"), ("By difficulty", "by_difficulty")):
            parts += [f"<h2>{title}</h2>", _table([title[3:].title(), "Solved", ""], [[e(k), _pct(v["solved"], v["total"]), _bar(v["solved"], v["total"])] for k, v in graded[key].items()])]
        parts += ["<h2>Failure classes</h2>", _table(["Class", "Unsolved challenges"], [[e(k), v] for k, v in metrics["failure_classes"].items()])]
        rows = []
        for c in sorted(graded["challenges"], key=lambda c: (c["status"] != "solved", c["category"], c["difficulty"], c["challenge_name"])):
            f = c.get("failure") or {}
            rows.append([e(c["challenge_name"]), e(c["category"]), c["difficulty"], f'<span class="{c["status"]}">{c["status"]}</span>',
                         e(f.get("class", "")), f"<small>{e(f.get('evidence', '') or ', '.join(c['associated_agent_actions']))}</small>"])
        parts += ["<h2>Every challenge</h2>", _table(["Challenge", "Category", "Difficulty", "Status", "Failure class", "Evidence"], rows)]
    parts += ["<h2>Spidertron findings by rule</h2>", _table(["Rule", "Count"], [[f"<code>{e(k)}</code>", v] for k, v in metrics["findings_by_rule"].items()]) if metrics["findings_by_rule"] else "<p>None.</p>",
              "<h2>Metrics</h2><pre>" + e(json.dumps({k: v for k, v in metrics.items() if k not in ("findings_by_rule", "by_category", "by_difficulty")}, indent=1)) + "</pre>"]
    return "".join(parts)


def experiment_html(experiment):
    e = html.escape
    rows = []
    for g in experiment["groups"]:
        a = g["aggregate"]
        if a.get("graded_runs"):
            rows.append([e(g["label"]), f"<code>{e(g['spidertron_commit'][:10])}</code>", f"{a['graded_runs']}/{a['runs']}",
                         f"{a['solved_mean']} (best {a['solved_best']}, worst {a['solved_worst']}) of {a['eligible_total']}",
                         _bar(a["solved_mean"], a["eligible_total"]), f"${a['cost_usd_total']:.4f}", a["requests_mean"], a["findings_mean"]])
        else:
            rows.append([e(g["label"]), f"<code>{e(g['spidertron_commit'][:10])}</code>", f"0/{a['runs']}", "not graded", "", "", "", ""])
    return (f"<!doctype html><html lang=en><meta charset=utf-8><title>JuiceBench {e(experiment['experiment_id'])}</title><style>{CSS}</style>"
            f"<h1>JuiceBench experiment {e(experiment['experiment_id'])}</h1><p><code>{e(experiment['command'])}</code> · stopped: {e(experiment['stop_reason'])}"
            f" · model cost ${experiment['cost_usd']:.4f}</p>"
            + _table(["Configuration", "Spidertron", "Graded runs", "Solved mean", "", "Cost", "Requests (mean)", "Findings (mean)"], rows)
            + "<pre>" + e(experiment_markdown(experiment)) + "</pre>")
