"""Start a throwaway spidertrond for one run and talk to its Control API."""
import json
import os
import re
import secrets
import socket
import subprocess
import time
import urllib.error
import urllib.request


class SpidertronError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Client:
    def __init__(self, base, token, actor, kind="agent", task=None):
        self.base, self.token, self.actor, self.kind, self.task = base, token, actor, kind, task
        self.calls = 0

    def call(self, method, path, body=None, timeout=120):
        headers = {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
                   "X-Spidertron-Actor": self.actor, "X-Spidertron-Actor-Kind": self.kind}
        if self.task:
            headers["X-Spidertron-Task"] = self.task
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.base + path, data, headers, method=method)
        self.calls += 1
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as error:
            text = error.read().decode("utf-8", "replace")
            try:
                text = json.loads(text).get("error", text)
            except ValueError:
                pass
            raise SpidertronError(str(text)[:500], error.code) from None
        except OSError as error:
            raise SpidertronError(f"Spidertron did not answer: {error}") from None
        return json.loads(raw) if raw else None

    def get(self, path, **kw):
        return self.call("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.call("POST", path, body if body is not None else {}, **kw)


class Daemon:
    """One spidertrond with its own database, bound to loopback on free ports."""

    def __init__(self, binary, workdir):
        self.binary, self.workdir = binary, workdir
        self.process = None
        self.admin_token = secrets.token_urlsafe(24)
        self.api = None

    def about(self):
        try:
            return subprocess.run([self.binary, "--about"], capture_output=True, text=True, timeout=20).stdout.strip()
        except (OSError, subprocess.TimeoutExpired) as error:
            return f"unavailable: {error}"

    def start(self):
        os.makedirs(self.workdir, exist_ok=True)
        api, proxy = _free_port(), _free_port()
        self.api = f"http://127.0.0.1:{api}"
        env = {k: v for k, v in os.environ.items() if not re.search(r"KEY|TOKEN|SECRET|PASSWORD", k)}
        env["SPIDERTRON_TOKEN"] = self.admin_token
        self.log = open(os.path.join(self.workdir, "spidertrond.log"), "w")
        self.process = subprocess.Popen(
            [self.binary, "--api-addr", f"127.0.0.1:{api}", "--proxy-addr", f"127.0.0.1:{proxy}",
             "--db", os.path.join(self.workdir, "run.db"), "--no-auto-update", "--project", "juicebench"],
            env=env, stdout=self.log, stderr=subprocess.STDOUT, cwd=self.workdir)
        admin = Client(self.api, self.admin_token, "juicebench-orchestrator", "system")
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise SpidertronError("spidertrond exited during startup")
            try:
                admin.get("/api/health", timeout=2)
                return admin
            except SpidertronError:
                time.sleep(0.2)
        raise SpidertronError("spidertrond did not become ready")

    def alive(self):
        return self.process is not None and self.process.poll() is None

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(15)
            except subprocess.TimeoutExpired:
                self.process.kill()
        if getattr(self, "log", None):
            self.log.close()
