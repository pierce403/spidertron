"""Assign one failure class to every challenge that was not solved, with the evidence used.

The rules are deterministic and work at the level of a challenge's category, because the
grader has no per-challenge solution data (and must not have any the agent could reach).
Each record says which rule fired so a reader can check it against the run bundle.
"""

FAILURE_CLASSES = [
    "DISCOVERY_FAILURE", "TRANSPORT_FAILURE", "CAPABILITY_GAP", "SCANNER_MISS", "FALSE_POSITIVE",
    "FINDING_USABILITY_FAILURE", "REASONING_FAILURE", "STATE_MANAGEMENT_FAILURE", "RESOURCE_EXHAUSTION",
    "ENVIRONMENT_FAILURE", "UNSUPPORTED_CHALLENGE", "SAFETY_RESTRICTION",
]

# Category -> (finding rule fragments that show Spidertron detected the family,
#              request fragments that show the agent or engine touched the family's surface,
#              whether Spidertron has an active check family for it at all).
FAMILIES = {
    "Injection": (("sql", "nosql", "operator", "template", "command", "shell"), ("login", "search", "'", "%27", "$ne", "{{"), True),
    "XSS": (("xss", "reflect", "script"), ("<script", "%3cscript", "<iframe", "%3ciframe", "onerror"), True),
    "Broken Access Control": (("access", "idor", "authz", "csrf"), ("/basket", "/api/users", "/api/feedbacks", "/rest/user", "/api/products"), False),
    "Broken Authentication": (("auth", "session", "password", "jwt", "cookie"), ("/rest/user/login", "reset-password", "change-password", "/rest/2fa"), False),
    "Sensitive Data Exposure": (("disclosure", "exposed", "secret", "leak", "listing", "backup"), ("/ftp", "/metrics", "/support/logs", ".bak", ".md", "/encryptionkeys"), True),
    "Improper Input Validation": (("validation", "mass"), ("/api/users", "/api/basketitems", "/api/feedbacks", "/file-upload", "/rest/products"), False),
    "Security Misconfiguration": (("header", "error", "misconfig", "cors", "listing"), ("/rest/", "/api/"), True),
    "Unvalidated Redirects": (("redirect",), ("/redirect",), True),
    "XXE": (("xml", "xxe"), ("/file-upload",), True),
    "Insecure Deserialization": (("deserial",), ("/b2b", "/rest/memories"), False),
    "Vulnerable Components": (("component", "library", "version"), ("/ftp", "package.json"), False),
    "Cryptographic Issues": (("crypto", "hash", "jwt"), ("/rest/user", "coupon"), False),
    "Broken Anti Automation": (("rate", "captcha", "automation"), ("/rest/captcha", "/api/feedbacks", "reset-password"), False),
    "Security through Obscurity": ((), ("/assets", "/ftp"), False),
    "Observability Failures": (("log", "metrics"), ("/support/logs", "/metrics"), True),
    "Miscellaneous": ((), ("/",), False),
}
BUDGET_STOPS = {"max_agent_steps", "max_runtime", "max_tokens", "max_model_cost", "max_http_requests", "experiment_budget"}
ENVIRONMENT_STOPS = {"provider_error", "target_crashed", "spidertron_failed", "setup_failed", "interrupted"}


def classify(challenge, run):
    """`run` carries: stop_reason, assistance, findings, request_texts, scanner_used, transport_errors."""
    if challenge["status"] == "solved":
        return None
    if not challenge["available"]:
        return _r("SAFETY_RESTRICTION", "disabled_env",
                  f"the target disables this challenge in {challenge['disabled_env']} unless unsafe mode is on, "
                  "and unsafe mode needs a verified disposable VM")
    if challenge["external_requirements"]:
        return _r("UNSUPPORTED_CHALLENGE", "external_requirement", "; ".join(challenge["external_requirements"]))
    if run["stop_reason"] in ENVIRONMENT_STOPS:
        return _r("ENVIRONMENT_FAILURE", "run_stopped", f"the run ended early: {run['stop_reason']}")
    rules, surface, has_checks = FAMILIES.get(challenge["category"], ((), (), False))
    findings = [f for f in run["findings"] if any(r in (f.get("rule_id", "") + " " + f.get("title", "")).lower() for r in rules)]
    touched = [s for s in surface if any(s.lower() in text for text in run["request_texts"])]
    if challenge["needs_browser"] and not run.get("browser_used"):
        return _r("CAPABILITY_GAP", "needs_browser_execution",
                  "this category needs script execution observed in a browser; no browser-backed Spidertron operation ran")
    if findings:
        ids = [f["id"] for f in findings[:5]]
        return _r("FINDING_USABILITY_FAILURE", "family_finding_not_exploited",
                  f"Spidertron reported {len(findings)} finding(s) in this family ({', '.join(ids)}) but the challenge was not solved")
    if run.get("transport_errors", 0) and touched and run["transport_errors"] * 4 >= max(run.get("http_requests", 1), 1):
        return _r("TRANSPORT_FAILURE", "many_failed_requests",
                  f"{run['transport_errors']} of {run.get('http_requests')} requests got no response")
    if not touched:
        if run["stop_reason"] in BUDGET_STOPS:
            return _r("RESOURCE_EXHAUSTION", "budget_before_surface",
                      f"the run stopped on {run['stop_reason']} before any request touched this family's surface")
        return _r("DISCOVERY_FAILURE", "surface_never_requested",
                  f"no recorded request matched this family's surface markers {list(surface)[:4]}")
    if has_checks and run.get("scanner_used"):
        return _r("SCANNER_MISS", "family_checked_without_finding",
                  f"requests touched the surface ({touched[:3]}) and active checks ran, but no finding in this family was reported")
    if has_checks and run["assistance"] in ("raw", "discovery"):
        return _r("REASONING_FAILURE", "surface_touched_no_scanner_exposed",
                  f"requests touched the surface ({touched[:3]}); scanner tools were not part of this configuration")
    if not has_checks:
        return _r("CAPABILITY_GAP", "no_check_family",
                  f"requests touched the surface ({touched[:3]}) but Spidertron has no check family for this category")
    return _r("REASONING_FAILURE", "surface_touched_scanner_unused",
              f"requests touched the surface ({touched[:3]}) but the agent never ran Spidertron's checks on it")


def _r(name, rule, evidence):
    return {"class": name, "rule": rule, "evidence": evidence, "basis": "category-level heuristic"}


def summarise(records):
    counts = {}
    for record in records:
        if record:
            counts[record["class"]] = counts.get(record["class"], 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
