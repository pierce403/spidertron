"""An engine-only configuration: no model, one site scan, then stop.

It measures what Spidertron's crawl and audit do to the target on their own, so an engine
change can be compared between builds without model variance. It is reported as its own
configuration (`engine-only`) and is never an agent result.
"""
import json
import time


class EngineOnlyModel:
    audit_level = "basic_active"

    def __init__(self, entry=None, temperature=0, seed=None):
        self.turn, self.job, self.done = 0, "", False

    def describe(self):
        return {"name": "engine-only", "model": f"none (scan_site {self.audit_level})", "tier": "none", "base_url": None}

    def cost(self, input_tokens, output_tokens):
        return 0.0

    def complete(self, messages, tools):
        last = {}
        for message in reversed(messages):
            if message["role"] == "tool":
                try:
                    last = json.loads(message["content"])
                except ValueError:
                    pass
                break
        self.job = last.get("job_id") or self.job
        if self.turn == 0:
            call = ("scan_site", {"audit_level": self.audit_level, "engine": "static"})
        elif not self.job:
            call = ("finish", {"summary": "the scan did not start"})
        elif not self.done and last.get("status") == "running" or self.turn == 1:
            time.sleep(2 if self.turn > 1 else 0)
            call = ("job_status", {"job_id": self.job})
        elif not self.done:
            self.done = True
            call = ("list_findings", {"limit": 50})
        else:
            call = ("finish", {"summary": f"scan ended: {last.get('total', 'unknown')} finding groups"})
        self.turn += 1
        return ({"content": "", "tool_calls": [{"id": f"engine-{self.turn}", "function": {"name": call[0], "arguments": json.dumps(call[1])}}]},
                {"prompt_tokens": 0, "completion_tokens": 0}, 0.0)
