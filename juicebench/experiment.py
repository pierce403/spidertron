"""Several runs under one aggregate budget: repetitions, assistance ablations and development rounds."""
import datetime
import json
import os

from . import config as cfg, report
from .run import _git, run_once


class Experiment:
    def __init__(self, config, command, runner=run_once):
        self.config, self.runner = config, runner
        self.id = datetime.datetime.now().strftime("exp-%Y%m%d-%H%M%S")
        reports = config["benchmark"]["reports_dir"]
        self.dir = os.path.join(reports if os.path.isabs(reports) else os.path.join(cfg.REPO, reports), self.id)
        os.makedirs(self.dir, exist_ok=True)
        self.data = {"experiment_id": self.id, "command": command, "groups": [], "cost_usd": 0.0, "stop_reason": "running",
                     "max_experiment_cost_usd": config["benchmark"].get("max_experiment_cost_usd", 0)}

    def remaining(self):
        limit = self.data["max_experiment_cost_usd"]
        return None if limit <= 0 else limit - self.data["cost_usd"]

    def group(self, label, repetitions, cycle=None, **run_args):
        """Run one configuration `repetitions` times. Returns False when the experiment must stop."""
        group = {"label": label, "cycle": cycle, "spidertron_commit": _git("rev-parse", "HEAD"), "runs": [], "aggregate": {}}
        self.data["groups"].append(group)
        for repetition in range(1, repetitions + 1):
            remaining = self.remaining()
            if remaining is not None and remaining <= 0:
                self.data["stop_reason"] = "experiment_budget"
                break
            metrics = self.runner(self.config, label=label, cycle=cycle, repetition=repetition, cost_allowance=remaining, **run_args)
            group["runs"].append(metrics)
            self.data["cost_usd"] = round(self.data["cost_usd"] + metrics["agent"].get("cost_usd", 0), 6)
            group["aggregate"] = report.aggregate(group["runs"])
            self.save()
            print(report.terminal_summary(metrics), flush=True)
            if metrics["stop_reason"] in ("interrupted",):
                self.data["stop_reason"] = "interrupted"
                break
            if metrics["stop_reason"] == "target_crashed" and self.config["benchmark"].get("stop_on_safety_violation", True):
                self.data["stop_reason"] = "target_crashed"
                break
        group["aggregate"] = report.aggregate(group["runs"])
        self.save()
        return self.data["stop_reason"] == "running"

    def finish(self):
        if self.data["stop_reason"] == "running":
            self.data["stop_reason"] = "completed"
        self.save()
        return self.data

    def save(self):
        with open(os.path.join(self.dir, "experiment.json"), "w") as handle:
            json.dump(self.data, handle, indent=1, sort_keys=True)
        with open(os.path.join(self.dir, "summary.md"), "w") as handle:
            handle.write(report.experiment_markdown(self.data))
        with open(os.path.join(self.dir, "report.html"), "w") as handle:
            handle.write(report.experiment_html(self.data))
