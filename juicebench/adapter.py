"""The agent's only way to touch the target: a fixed set of Spidertron operations.

The model emits tool calls; this module turns each allowed call into Control API requests
made with a project-scoped `request_gen` token. There is no shell, file or network tool, the
target host and port are fixed here and never taken from the model, and grader paths are
refused before anything is sent. Every call is logged.
"""
import base64
import json
import re
import time
import urllib.parse

from .spidertron import SpidertronError

# Paths that would reveal grading state, solutions or target source. Refused for the agent and
# excluded from Spidertron's scope so crawls and scans skip them too.
DENIED_PATH_PREFIXES = ("/api/challenges", "/api/hints", "/snippets", "/rest/continue-code",
                        "/rest/repeat-notification", "/rest/country-mapping")
LEVELS = {"raw": 0, "discovery": 1, "scanner": 2, "confirmed": 3}
HOP_HEADERS = {"host", "content-length", "connection", "transfer-encoding"}


def denied(path):
    """True when a request path, after decoding, falls under a grader or solution prefix."""
    decoded = path
    for _ in range(3):
        decoded = urllib.parse.unquote(decoded)
    decoded = decoded.split("?")[0].split("#")[0].replace("\\", "/").lower()
    parts = []
    for part in decoded.split("/"):
        if part == "..":
            if parts:
                parts.pop()
        elif part not in ("", "."):
            parts.append(part)
    normal = "/" + "/".join(parts)
    return any(normal == p or normal.startswith(p + "/") or normal.startswith(p) for p in DENIED_PATH_PREFIXES)


def html_digest(body):
    """An HTML body without style, script and comment blocks and with whitespace collapsed.

    Returns None when nothing would be removed, so small pages and fragments stay exact.
    Markup, attributes and text are kept; the raw response remains available by exchange id.
    """
    stripped = re.sub(r"(?is)<!--.*?-->|<style\b.*?</style\s*>|<script\b[^>]*>.*?</script\s*>", "", body)
    if len(stripped) == len(body):
        return None
    return re.sub(r"[ \t\r\f]*\n\s*", "\n", stripped).strip()


def dechunk(body):
    """Decode a chunked response body for display; return the input unchanged when it is not well formed."""
    out, rest = [], body
    while rest:
        size_line, sep, rest = rest.partition("\r\n")
        try:
            size = int(size_line.split(";")[0].strip(), 16)
        except ValueError:
            return body
        if not sep:
            return body
        if size == 0:
            return "".join(out)
        # Sizes count bytes; work on the encoded form so multi-byte text stays aligned.
        raw = rest.encode("utf-8", "surrogatepass")
        out.append(raw[:size].decode("utf-8", "replace"))
        rest = raw[size:].decode("utf-8", "replace")
        if rest.startswith("\r\n"):
            rest = rest[2:]
    return "".join(out)


def _tool(name, description, properties=None, required=()):
    return {"type": "function", "function": {"name": name, "description": description, "parameters": {
        "type": "object", "properties": properties or {}, "required": list(required)}}}


S, I, B, O = {"type": "string"}, {"type": "integer"}, {"type": "boolean"}, {"type": "object"}

TOOL_SPECS = [
    (0, _tool("http_request", "Send one HTTP request to the target through Spidertron and get the response. "
              "Cookies from earlier responses and headers set with set_session_headers are added automatically.",
              {"method": S, "path": {**S, "description": "Path and query, e.g. /rest/products/search?q=a"},
               "headers": {**O, "description": "Extra request headers"},
               "body": {**S, "description": "Raw request body"},
               "json_body": {**O, "description": "JSON body; sets Content-Type"}}, ["method", "path"])),
    (0, _tool("read_exchange", "Read more of a recorded request or response by exchange id.",
              {"exchange_id": S, "part": {**S, "enum": ["request", "response"]}, "offset": I}, ["exchange_id"])),
    (0, _tool("list_history", "List recorded exchanges, newest first, with optional filters.",
              {"path_contains": S, "method": S, "status": I, "limit": I, "offset": I})),
    (0, _tool("set_session_headers", "Set headers sent with every later request (for example Authorization). "
              "Pass an empty object to clear them.", {"headers": O}, ["headers"])),
    (0, _tool("note", "Save a short note that stays visible for the rest of the run.", {"text": S}, ["text"])),
    (0, _tool("finish", "End the run when nothing more can be done.", {"summary": S}, ["summary"])),
    (1, _tool("crawl", "Start a Spidertron crawl of the target to discover pages, scripts and API paths. Returns a job id.",
              {"start_path": S, "engine": {**S, "enum": ["static", "browser"]}, "max_depth": I})),
    (1, _tool("job_status", "Progress and result of a crawl or scan job. Waits up to 20 seconds for it to finish.",
              {"job_id": S, "wait_seconds": I}, ["job_id"])),
    (1, _tool("cancel_job", "Stop a running crawl or scan job.", {"job_id": S}, ["job_id"])),
    (1, _tool("list_endpoints", "The application's endpoints as Spidertron knows them: method, path, parameters, "
              "statuses seen, and calls that the application's scripts declare but nobody has sent yet "
              "(often the write operations). Run crawl first.",
              {"contains": {**S, "description": "part of a path, or a method such as POST"},
               "kind": {**S, "enum": ["api", "page", "fallback", "asset"]}, "limit": I, "offset": I})),
    (1, _tool("list_parameters", "Request parameters and JSON keys Spidertron has seen, with where they occur.",
              {"contains": S, "location": S, "limit": I, "offset": I})),
    (2, _tool("scan_request", "Run Spidertron's active vulnerability checks against one recorded request "
              "(SQL injection, reflected input, traversal, redirects and more). Returns findings and what was checked.",
              {"exchange_id": S, "allow_state_changing": {**B, "description": "Needed to test POST bodies"}}, ["exchange_id"])),
    (2, _tool("confirm_sql_union", "When a GET query parameter looks SQL-injectable, let Spidertron work out how to "
              "close the query, how many UNION columns it needs and which columns are returned. Returns a value "
              "template to fill in; use it instead of guessing parentheses and column counts by hand.",
              {"exchange_id": {**S, "description": "Any recorded GET request to the endpoint, even one that returned an error"},
               "parameter": {**S, "description": "Query parameter name; the first one when omitted"}}, ["exchange_id"])),
    (2, _tool("scan_site", "Crawl the target and audit every page found. Returns a job id.",
              {"audit_level": {**S, "enum": ["passive", "basic_active", "extended_active"]},
               "engine": {**S, "enum": ["static", "browser"]}, "allow_state_changing": B})),
    (2, _tool("list_findings", "Findings from Spidertron's checks, most exploitable first. Each has a type, the "
              "endpoint and parameter, how far it was verified, and suggested next steps. Hardening findings cannot be "
              "exploited by sending requests.",
              {"actionability": {**S, "enum": ["exploit_lead", "exposure", "hardening"]},
               "contains": S, "severity": S, "limit": I, "offset": I})),
    (2, _tool("scanner_capabilities", "The active checks this Spidertron build can run.")),
    (3, _tool("finding_evidence", "Full detail for one finding: the evidence, the linked request and response.",
              {"finding_id": S}, ["finding_id"])),
    (3, _tool("reproduce_finding", "Replay the request linked to a finding and report whether the response matches.",
              {"finding_id": S}, ["finding_id"])),
]


class Budget(Exception):
    pass


class Adapter:
    def __init__(self, client, project_id, target_host, target_port, level, limits, log, max_chars=3000):
        self.client, self.pid = client, project_id
        self.sleep = time.sleep
        self.host, self.port = target_host, target_port
        self.level = LEVELS[level]
        self.limits, self.log, self.max_chars = limits, log, max_chars
        self.cookies, self.session_headers, self.notes = {}, {}, []
        self.counts = {"tool_calls": 0, "http_requests": 0, "scanner_jobs": 0, "replays": 0, "denied": 0, "errors": 0}
        self.finished = None
        self.sequence = 0

    def tools(self):
        return [spec for level, spec in TOOL_SPECS if level <= self.level]

    def allowed(self):
        return {spec["function"]["name"] for spec in self.tools()}

    # -- dispatch --------------------------------------------------------------------------
    def call(self, name, arguments, call_id=None):
        self.sequence += 1
        self.counts["tool_calls"] += 1
        record = {"seq": self.sequence, "id": call_id or f"call-{self.sequence}", "tool": name, "arguments": arguments,
                  "started_at": time.time(), "exchange_ids": [], "finding_ids": []}
        self._record = record
        try:
            if name not in self.allowed():
                self.counts["denied"] += 1
                record["outcome"] = "denied"
                result = {"error": f"'{name}' is not an available tool. Available: {sorted(self.allowed())}"}
            elif not isinstance(arguments, dict):
                record["outcome"] = "error"
                result = {"error": "tool arguments must be a JSON object"}
            else:
                # Models often echo fields of an earlier result back as arguments. Unknown
                # names are dropped and reported instead of failing the whole call.
                accepted = self._properties(name)
                ignored = sorted(k for k in arguments if k not in accepted)
                result = getattr(self, "t_" + name)(**{k: v for k, v in arguments.items() if k in accepted})
                if ignored:
                    record["ignored_arguments"] = ignored
                    result = dict(result, ignored_arguments=ignored)
                record.setdefault("outcome", "ok" if "error" not in result else "error")
        except Budget as limit:
            record["outcome"] = "budget"
            result = {"error": str(limit)}
        except TypeError as error:
            record["outcome"] = "error"
            # Name the accepted parameters so the next attempt can be correct.
            result = {"error": f"bad arguments for {name}: {str(error).replace('Adapter.t_', '')}; {self._expected(name)}"}
        except SpidertronError as error:
            record["outcome"] = "spidertron_error"
            result = {"error": f"Spidertron refused or failed: {error}"}
        if record["outcome"] not in ("ok", "denied"):
            self.counts["errors"] += 1
        record["finished_at"] = time.time()
        text = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
        record["result_chars"] = len(text)
        record["result_preview"] = text[:1500]
        self.log(record)
        return text, record

    def refuse(self, name, arguments, call_id, outcome, message):
        """Log a call that the agent loop answered without running it."""
        self.sequence += 1
        self.counts["tool_calls"] += 1
        self.counts["errors"] += 1
        now = time.time()
        text = json.dumps({"error": message}, separators=(",", ":"))
        record = {"seq": self.sequence, "id": call_id or f"call-{self.sequence}", "tool": name, "arguments": arguments,
                  "started_at": now, "finished_at": now, "exchange_ids": [], "finding_ids": [], "outcome": outcome,
                  "result_chars": len(text), "result_preview": text}
        self.log(record)
        return text, record

    def _properties(self, name):
        for _, spec in TOOL_SPECS:
            if spec["function"]["name"] == name:
                return set(spec["function"]["parameters"].get("properties", {}))
        return set()

    def _expected(self, name):
        for _, spec in TOOL_SPECS:
            if spec["function"]["name"] == name:
                parameters = spec["function"]["parameters"]
                return f"accepted: {sorted(parameters.get('properties', {}))}, required: {parameters.get('required', [])}"
        return ""

    def _clip(self, text, offset=0):
        chunk = text[offset:offset + self.max_chars]
        more = len(text) - offset - len(chunk)
        return chunk, max(more, 0)

    # -- level 0: raw HTTP -----------------------------------------------------------------
    def _local_path(self, path):
        """A path on the fixed target, or None. A full URL is accepted only for that target."""
        if not isinstance(path, str):
            return None
        if path.startswith("/") and not path.startswith("//"):
            return path
        parts = urllib.parse.urlsplit(path)
        if parts.scheme in ("http", "https") and parts.hostname == self.host and (parts.port or 80) == self.port:
            return (parts.path or "/") + ("?" + parts.query if parts.query else "")
        return None

    def t_http_request(self, path, method=None, headers=None, body=None, json_body=None):
        if not method:  # models leave it out for plain reads
            method = "POST" if (body or json_body) else "GET"
        path = self._local_path(path)
        if path is None:
            return {"error": "path must start with / (the target host is fixed; other hosts cannot be reached)"}
        path = path.replace(" ", "%20")  # a space would end the request target
        if any(c in path for c in "\r\n") or any(c in str(method) for c in " \r\n"):
            return {"error": "method and path must not contain line breaks; percent-encode them"}
        if denied(path):
            self.counts["denied"] += 1
            self._record["outcome"] = "denied"
            return {"error": "this path is outside the test scope"}
        if self.counts["http_requests"] >= self.limits["max_http_requests"]:
            raise Budget("HTTP request budget exhausted")
        merged = dict(self.session_headers)
        merged.update({str(k): str(v) for k, v in (headers or {}).items()})
        # Models often pass the JSON in `body` and treat `json_body` as a flag ("true", {}, "").
        flag = body and (json_body in ({}, [], "") or json_body is True
                         or (isinstance(json_body, str) and json_body.strip().lower() in ("true", "yes", "1")))
        if flag:
            merged.setdefault("Content-Type", "application/json")
        elif json_body is not None and json_body is not False:
            body = json_body if isinstance(json_body, str) else json.dumps(json_body)
            merged.setdefault("Content-Type", "application/json")
        if body and not any(k.lower() == "content-type" for k in merged):
            # A body without a type is usually rejected by the server; name the obvious ones.
            text = str(body).strip()
            if text[:1] in "{[":
                try:
                    json.loads(text)
                    merged["Content-Type"] = "application/json"
                except ValueError:
                    pass
            elif re.fullmatch(r"[^=&\s]+=[^&\s]*(&[^=&\s]+=[^&\s]*)*", text):
                merged["Content-Type"] = "application/x-www-form-urlencoded"
        lines = [f"{str(method).upper()} {path} HTTP/1.1", f"Host: {self.host}:{self.port}"]
        for key, value in merged.items():
            if key.lower() in HOP_HEADERS or "\n" in value or "\r" in value:
                continue
            lines.append(f"{key}: {value}")
        if self.cookies and not any(k.lower() == "cookie" for k in merged):
            lines.append("Cookie: " + "; ".join(f"{k}={v}" for k, v in self.cookies.items()))
        payload = (body or "").encode()
        if payload or str(method).upper() in ("POST", "PUT", "PATCH"):
            lines.append(f"Content-Length: {len(payload)}")
        lines.append("Connection: close")
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode() + payload
        outcome = self.client.post(f"/api/projects/{self.pid}/replay/oneshot", {
            "target_host": self.host, "target_port": self.port, "use_tls": False,
            "raw_request_base64": base64.b64encode(raw).decode(), "source": "agent"})
        self.counts["http_requests"] += 1
        exchange = outcome.get("exchange") or {}
        if exchange.get("id"):
            self._record["exchange_ids"].append(exchange["id"])
        return self._response_view(exchange, outcome.get("raw_response_text") or "", outcome.get("error_text") or "")

    def _response_view(self, exchange, raw, error):
        head, _, body = raw.partition("\r\n\r\n")
        header_lines = head.split("\r\n")[1:]
        if any(l.lower().replace(" ", "") == "transfer-encoding:chunked" for l in header_lines):
            body = dechunk(body)
        for line in header_lines:
            name, _, value = line.partition(":")
            if name.lower() == "set-cookie":
                pair = value.strip().split(";")[0]
                key, _, val = pair.partition("=")
                if key:
                    self.cookies[key.strip()] = val.strip()
        keep = ("content-type", "location", "set-cookie", "www-authenticate", "server", "access-control-allow-origin",
                "content-disposition", "allow", "content-security-policy")
        common = ("x-content-type-options", "x-frame-options", "x-xss-protection", "x-download-options", "x-request-id")
        shown = lambda name: name in keep or (name.startswith("x-") and name not in common)
        content_type = next((l.partition(":")[2].strip().lower() for l in header_lines if l.lower().startswith("content-type:")), "")
        digest = html_digest(body) if "html" in content_type else None
        chunk, more = self._clip(digest if digest is not None else body)
        view = {"exchange_id": exchange.get("id"), "status": exchange.get("status_code"),
                "headers": [l for l in header_lines if shown(l.split(":")[0].lower())][:12],
                "body": chunk, "body_chars": len(body)}
        if digest is not None:
            view["body_note"] = "style, script and comment blocks removed; read_exchange returns the raw response"
        if more:
            view["more"] = f"{more} more characters; read_exchange with offset {self.max_chars}"
        if error or exchange.get("status_code") is None:
            view["error"] = error or exchange.get("error_text") or "no response was received"
            view["failure_stage"] = exchange.get("failure_stage")
        return view

    def t_read_exchange(self, exchange_id, part="response", offset=0):
        detail = self.client.get(f"/api/projects/{self.pid}/exchanges/{urllib.parse.quote(str(exchange_id), safe='')}")
        if denied(detail["summary"].get("path") or "/"):
            self.counts["denied"] += 1
            return {"error": "this exchange is outside the test scope"}
        text = detail["resp_text"] if part != "request" else detail["req_text"]
        if part != "request":
            head, sep, body = text.partition("\r\n\r\n")
            if "transfer-encoding: chunked" in head.lower():
                text = head + sep + dechunk(body)
        chunk, more = self._clip(text, max(int(offset or 0), 0))
        return {"exchange_id": exchange_id, "part": part, "offset": offset, "text": chunk, "more_chars": more}

    def t_list_history(self, path_contains=None, method=None, status=None, limit=20, offset=0):
        rows = self.client.get(f"/api/projects/{self.pid}/exchanges?limit=1000")
        out = []
        for row in rows:
            if denied(row.get("path") or "/"):
                continue
            if path_contains and str(path_contains).lower() not in (row["path"] + "?" + (row.get("query") or "")).lower():
                continue
            if method and row["method"].upper() != str(method).upper():
                continue
            if status and row.get("status_code") != int(status):
                continue
            out.append({"exchange_id": row["id"], "n": row["sequence_num"], "method": row["method"],
                        "path": row["path"] + (("?" + row["query"]) if row.get("query") else ""),
                        "status": row.get("status_code"), "bytes": row.get("resp_len"), "source": row.get("source")})
        limit, offset = min(max(int(limit or 20), 1), 50), max(int(offset or 0), 0)
        return {"total": len(out), "offset": offset, "exchanges": out[offset:offset + limit]}

    def t_set_session_headers(self, headers):
        self.session_headers = {str(k): str(v) for k, v in (headers or {}).items() if k.lower() not in HOP_HEADERS}
        view = {"session_headers": sorted(self.session_headers)}
        auth = next((v for k, v in self.session_headers.items() if k.lower() == "authorization"), "")
        if auth and " " not in auth.strip() and auth.count(".") == 2:
            view["note"] = ("the Authorization value is a bare token with no scheme; "
                            "most applications expect 'Bearer <token>'")
        return view

    def t_note(self, text):
        if str(text)[:400] in self.notes:
            return {"saved": True, "notes": len(self.notes), "already_saved": True}
        self.notes.append(str(text)[:400])
        self.notes = self.notes[-25:]
        return {"saved": True, "notes": len(self.notes)}

    def t_finish(self, summary=""):
        self.finished = str(summary)[:2000]
        return {"finished": True}

    # -- level 1: discovery ----------------------------------------------------------------
    def _start_job(self, body):
        if self.counts["scanner_jobs"] >= self.limits["max_scanner_jobs"]:
            raise Budget("scanner job budget exhausted")
        job = self.client.post(f"/api/projects/{self.pid}/quickscan", body)
        self.counts["scanner_jobs"] += 1
        return {"job_id": job["id"], "status": job["status"], "hint": "call job_status until it is no longer running"}

    def t_crawl(self, start_path="/", engine="static", max_depth=3):
        if denied(start_path or "/"):
            return {"error": "this path is outside the test scope"}
        return self._start_job({"target": f"http://{self.host}:{self.port}{start_path or '/'}", "mode": "crawl",
                                "engine": engine if engine in ("static", "browser") else "static",
                                "max_depth": min(max(int(max_depth or 3), 0), 6), "max_pages": 400})

    def t_job_status(self, job_id, wait_seconds=20):
        path = f"/api/projects/{self.pid}/quickscan/{urllib.parse.quote(str(job_id), safe='')}"
        # Wait a bounded time for the job here, so a step is not spent on every poll.
        deadline = time.time() + min(max(float(wait_seconds or 0), 0), 60)
        job = self.client.get(path)
        while job.get("status") == "running" and time.time() < deadline:
            self.sleep(1)
            job = self.client.get(path)
        keys = ("id", "status", "phase", "pages_crawled", "urls_discovered", "findings_count", "audit_requests_sent",
                "audit_checks_skipped", "error_text", "current_url")
        view = {k: job.get(k) for k in keys}
        coverage = job.get("audit_check_coverage") or []
        hits = [c for c in coverage if c.get("finding_ids")]
        if coverage:
            view["checks_run"] = len(coverage)
            view["checks_with_findings"] = [{"check": c["check_id"], "where": c["insertion_point"],
                                             "finding_ids": c["finding_ids"]} for c in hits[:20]]
        return view

    def t_cancel_job(self, job_id):
        self.client.post(f"/api/projects/{self.pid}/quickscan/{urllib.parse.quote(str(job_id), safe='')}/cancel")
        return {"cancelled": True}

    def _summary(self):
        return self.client.get(f"/api/projects/{self.pid}/discovery/summary")

    def t_list_endpoints(self, contains=None, limit=100, offset=0, kind=None):
        limit, offset = min(max(int(limit or 100), 1), 200), max(int(offset or 0), 0)
        query = {"limit": 200, "offset": 0}
        if contains:
            query["contains"] = str(contains)
        if kind in ("api", "page", "fallback", "asset"):
            query["kind"] = kind
        try:
            page = self.client.get(f"/api/projects/{self.pid}/surface/agent?{urllib.parse.urlencode(query)}")
        except SpidertronError as error:
            if error.status != 404:
                raise
        else:
            # Grader and hint routes are not part of what the agent may see.
            rows = [e for e in page.get("endpoints", []) if not denied(e.get("path") or "/")]
            compact = lambda e: {k: v for k, v in e.items() if v not in ([], "", None, False) or k == "observed"}
            view = {"total": len(rows), "offset": offset, "by_kind": page.get("by_kind"), "incomplete": page.get("incomplete")}
            shown = rows[offset:offset + limit]
            if len(shown) <= 8:
                view["endpoints"] = [compact(e) for e in shown]
                return view
            # A long list goes one line per endpoint so the whole API fits in one reply.
            def line(e):
                text = f"{e.get('method')} {e.get('path')}"
                if e.get("query_parameters"):
                    text += "?" + "&".join(e["query_parameters"])
                if e.get("body_parameters"):
                    text += " body:" + ",".join(e["body_parameters"])
                if e.get("statuses"):
                    text += " -> " + ",".join(str(code) for code in e["statuses"])
                return text
            view["not_sent_yet"] = [line(e) for e in shown if not e.get("observed")]
            view["seen"] = [line(e) for e in shown if e.get("observed")]
            view["format"] = ("METHOD path?query body:fields -> statuses seen. not_sent_yet: a script declares the call "
                              "and nobody has requested it. Narrow with contains to get details and an exchange id.")
            return view
        rows = [e for e in self._summary().get("endpoints", []) if not denied(e.get("path") or "/")]
        if contains:
            rows = [e for e in rows if str(contains).lower() in e["path"].lower()]
        rows.sort(key=lambda e: e["path"])
        limit, offset = min(max(int(limit or 40), 1), 100), max(int(offset or 0), 0)
        return {"total": len(rows), "offset": offset,
                "endpoints": [{"path": e["path"], "from": e.get("provenance"),
                               "exchange_id": (e.get("exchange_ids") or [None])[0]} for e in rows[offset:offset + limit]]}

    def t_list_parameters(self, contains=None, location=None, limit=40, offset=0):
        rows = self._summary().get("parameters", [])
        if contains:
            rows = [p for p in rows if str(contains).lower() in p["name"].lower()]
        if location:
            rows = [p for p in rows if p.get("location") == location]
        rows.sort(key=lambda p: (p.get("location") or "", p["name"]))
        limit, offset = min(max(int(limit or 40), 1), 100), max(int(offset or 0), 0)
        return {"total": len(rows), "offset": offset,
                "parameters": [{"name": p["name"], "location": p.get("location"), "seen": p.get("count"),
                                "exchange_id": (p.get("sample_exchange_ids") or [None])[0]} for p in rows[offset:offset + limit]]}

    # -- level 2: scanner ------------------------------------------------------------------
    def t_confirm_sql_union(self, exchange_id, parameter=None):
        if self.counts["scanner_jobs"] >= self.limits["max_scanner_jobs"]:
            raise Budget("scanner job budget exhausted")
        body = {"exchange_id": str(exchange_id), "read_schema": True}
        if parameter:
            body["parameter"] = str(parameter)
        try:
            report = self.client.post(f"/api/projects/{self.pid}/scan/sql-union", body, timeout=300)
        except SpidertronError as error:
            if "not found" in str(error):
                return {"error": "no such exchange. Use an exchange_id returned by http_request, list_history or list_endpoints."}
            raise
        self.counts["scanner_jobs"] += 1
        self.counts["http_requests"] += report.get("probes_sent") or 0
        finding = report.get("finding") or {}
        if finding.get("id"):
            self._record["finding_ids"].append(finding["id"])
        view = {k: report.get(k) for k in ("status", "reason", "parameter", "probes_sent", "context_prefix", "column_count",
                                           "reflected_columns", "value_template", "example_exchange_id")}
        if report.get("status") == "confirmed":
            view["how_to_use"] = ("Replace each {n} with an expression. Every column without braces must stay exactly "
                                  "as written or the request fails. Add FROM <table> before the trailing comment and "
                                  "send it as the parameter value (http_request encodes spaces; encode other special "
                                  "characters yourself).")
            schema = report.get("schema") or {}
            if schema.get("tables"):
                # Spidertron read these through the same UNION; names only, to keep the result short.
                view["tables"] = {t.get("name"): (t.get("columns") or [])[:20] for t in schema["tables"][:40]}
                view["schema_exchange_id"] = schema.get("exchange_id")
            elif report.get("schema_note"):
                view["schema_note"] = report["schema_note"]
        return view

    def t_scan_request(self, exchange_id, allow_state_changing=False):
        if self.counts["scanner_jobs"] >= self.limits["max_scanner_jobs"]:
            raise Budget("scanner job budget exhausted")
        try:
            result = self.client.post(f"/api/projects/{self.pid}/scan/active",
                                      {"exchange_id": str(exchange_id), "allow_state_changing": bool(allow_state_changing)}, timeout=300)
        except SpidertronError as error:
            if "not found" in str(error):
                return {"error": "no such exchange. Use an exchange_id returned by http_request, list_history or list_endpoints."}
            raise
        self.counts["scanner_jobs"] += 1
        findings = result.get("findings") or []
        coverage = result.get("check_coverage") or result.get("coverage") or []
        self._record["finding_ids"] += [f["id"] for f in findings if f.get("id")]
        statuses = {}
        for row in coverage:
            statuses[row.get("status")] = statuses.get(row.get("status"), 0) + 1
        return {"findings": [self._finding_view(f) for f in findings[:15]], "checks": statuses,
                "skipped_reasons": sorted({r.get("reason") for r in coverage if r.get("status") != "completed" and r.get("reason")})[:6],
                "probes_sent": result.get("probes_sent") or sum(len(r.get("probe_exchange_ids") or []) for r in coverage)}

    def t_scan_site(self, audit_level="basic_active", engine="static", allow_state_changing=False):
        level = audit_level if audit_level in ("passive", "basic_active", "extended_active") else "basic_active"
        return self._start_job({"target": f"http://{self.host}:{self.port}/", "mode": "crawl_and_audit",
                                "audit_level": level, "engine": engine if engine in ("static", "browser") else "static",
                                "allow_state_changing": bool(allow_state_changing) and engine == "browser",
                                "max_depth": 3, "max_pages": 400, "max_audit_requests": 3000})

    def _finding_view(self, f):
        return {"finding_id": f.get("id"), "rule": f.get("rule_id"), "title": f.get("title"), "severity": f.get("severity"),
                "confidence": f.get("confidence"), "status": f.get("status"), "exchange_id": f.get("exchange_id"),
                "evidence": (f.get("evidence") or "")[:300]}

    def _findings(self):
        return self.client.get(f"/api/projects/{self.pid}/findings")

    def t_list_findings(self, contains=None, severity=None, limit=20, offset=0, actionability=None):
        limit, offset = min(max(int(limit or 20), 1), 50), max(int(offset or 0), 0)
        # Spidertron's own agent view, when this build has one.
        filtered = bool(contains or severity)
        query = "limit=100&offset=0" if filtered else f"limit={limit}&offset={offset}"
        if actionability in ("exploit_lead", "exposure", "hardening"):
            query += f"&actionability={actionability}"
        try:
            page = self.client.get(f"/api/projects/{self.pid}/findings/agent?{query}")
        except SpidertronError as error:
            if error.status != 404:
                raise
        else:
            if not filtered:
                return page
            # A text or severity filter over the same view, so a type name such as
            # sql_injection matches what the unfiltered list showed.
            needle = str(contains or "").lower()
            text = lambda f: " ".join(str(f.get(k) or "") for k in ("type", "rule_id", "title", "actionability")) + \
                " " + str((f.get("target") or {}).get("path") or "") + " " + str((f.get("target") or {}).get("parameter") or "")
            rows = [f for f in page.get("findings", []) if needle in text(f).lower()
                    and (not severity or str(f.get("severity", "")).lower() == str(severity).lower())]
            return {"total": len(rows), "offset": offset, "findings": rows[offset:offset + limit]}
        rows = self._findings()
        if contains:
            needle = str(contains).lower()
            rows = [f for f in rows if needle in (f.get("title", "") + f.get("rule_id", "") + f.get("category", "")).lower()]
        if severity:
            rows = [f for f in rows if f.get("severity", "").lower() == str(severity).lower()]
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        rows.sort(key=lambda f: (rank.get(f.get("severity", "").lower(), 4), f.get("rule_id", ""), f.get("id", "")))
        limit, offset = min(max(int(limit or 20), 1), 50), max(int(offset or 0), 0)
        return {"total": len(rows), "offset": offset, "findings": [self._finding_view(f) for f in rows[offset:offset + limit]]}

    def t_scanner_capabilities(self):
        catalog = self.client.get("/api/scanner/checks")
        return {"version": catalog.get("version"),
                "checks": [{"id": c.get("id"), "level": c.get("level") or c.get("profile"), "name": c.get("name") or c.get("title")}
                           for c in catalog.get("checks", [])]}

    # -- level 3: confirmed findings -------------------------------------------------------
    def _finding(self, finding_id):
        for f in self._findings():
            if f.get("id") == finding_id:
                return f
        return None

    def t_finding_evidence(self, finding_id):
        f = self._finding(str(finding_id))
        if not f:
            return {"error": "no such finding"}
        view = dict(self._finding_view(f), description=(f.get("description") or "")[:600],
                    remediation=(f.get("remediation") or "")[:200], evidence=(f.get("evidence") or "")[:1200])
        if f.get("exchange_id"):
            detail = self.client.get(f"/api/projects/{self.pid}/exchanges/{f['exchange_id']}")
            view["request"] = detail["req_text"][:1200]
            view["response"] = detail["resp_text"][:1500]
        return view

    def t_reproduce_finding(self, finding_id):
        f = self._finding(str(finding_id))
        if not f or not f.get("exchange_id"):
            return {"error": "the finding has no linked request to replay"}
        detail = self.client.get(f"/api/projects/{self.pid}/exchanges/{f['exchange_id']}")
        summary = detail["summary"]
        if denied(summary.get("path") or "/"):
            return {"error": "this exchange is outside the test scope"}
        outcome = self.client.post(f"/api/projects/{self.pid}/replay/oneshot", {
            "target_host": self.host, "target_port": self.port, "use_tls": False,
            "raw_request_base64": detail["req_raw_base64"], "parent_exchange_id": f["exchange_id"], "source": "agent"})
        self.counts["replays"] += 1
        self.counts["http_requests"] += 1
        exchange = outcome.get("exchange") or {}
        if exchange.get("id"):
            self._record["exchange_ids"].append(exchange["id"])
        same_status = exchange.get("status_code") == summary.get("status_code")
        return {"finding_id": finding_id, "replayed_exchange_id": exchange.get("id"), "original_status": summary.get("status_code"),
                "replayed_status": exchange.get("status_code"), "same_status": same_status,
                "original_bytes": summary.get("resp_len"), "replayed_bytes": exchange.get("resp_len")}
