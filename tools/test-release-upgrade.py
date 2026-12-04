#!/usr/bin/env python3
"""Open a project file written by a released daemon with a new build and compare every row.

    python3 tools/test-release-upgrade.py /path/to/released/spidertrond target/debug/spidertrond

The released daemon proxies requests to a loopback server into a new SQLite project file
and stops. The new daemon opens that file. Every row the file had must still be there,
unchanged, in every table except node_meta, which a daemon rewrites when it starts. The
recorded messages must read back through the API, the file must pass SQLite's integrity
and foreign key checks, and the new daemon must record further traffic into it.

Run it for any change to the store's schema or to how stored rows are rewritten. It needs
no package beyond the Python standard library and makes no request outside loopback. Both
daemons run with their home directory inside a temporary directory.
"""
import argparse
import base64
import http.server
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

TOKEN = "release-upgrade-fixture"
LARGE = bytes((n * 7 + 3) % 256 for n in range(300_000))
MESSAGE_COLUMNS = {
    "req_headers_json", "resp_headers_json", "interim_resp_json",
    "req_raw", "resp_raw", "req_original_raw", "resp_original_raw",
}


class Target(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path.startswith("/missing"):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/large"):
            body, kind = LARGE, "application/octet-stream"
        else:
            body, kind = f"<html><title>fixture</title>{self.path}</html>".encode(), "text/html"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Dup", "1")
        self.send_header("x-dup", "2")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def api(port, path):
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", headers={"Authorization": f"Bearer {TOKEN}"})
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with direct.open(request, timeout=30) as response:
        return json.loads(response.read())


def items(value, key):
    return value if isinstance(value, list) else value[key]


class Daemon:
    def __init__(self, binary, work, name):
        self.api_port, self.proxy_port = free_port(), free_port()
        self.log_path = os.path.join(work, f"{name}.log")
        self.log = open(self.log_path, "w")
        home = dict(os.environ, HOME=work, XDG_DATA_HOME=work, XDG_CONFIG_HOME=work)
        self.process = subprocess.Popen(
            [binary, "--db", os.path.join(work, "project.db"),
             "--api-addr", f"127.0.0.1:{self.api_port}", "--proxy-addr", f"127.0.0.1:{self.proxy_port}",
             "--token", TOKEN, "--no-auto-update"],
            stdout=self.log, stderr=subprocess.STDOUT, env=home)
        deadline = time.monotonic() + 300
        while True:
            try:
                self.status = api(self.api_port, "/api/status")
                return
            except (OSError, ValueError):
                if self.process.poll() is not None or time.monotonic() > deadline:
                    self.stop()
                    raise SystemExit(f"{binary} did not start:\n{open(self.log_path).read()[-2000:]}")
                time.sleep(0.2)

    def fetch(self, target_port, path):
        proxied = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{self.proxy_port}"}))
        try:
            with proxied.open(f"http://127.0.0.1:{target_port}{path}", timeout=30) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            return error.read()

    def exchanges(self):
        project = items(api(self.api_port, "/api/projects"), "projects")[0]["id"]
        listed = items(api(self.api_port, f"/api/projects/{project}/exchanges?limit=200"), "exchanges")
        return project, listed

    def stop(self):
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(30)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.log.close()


def snapshot(path):
    """Rows of every table with columns in name order, read without write access."""
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    tables = {}
    names = conn.execute(
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
    for (table,) in names.fetchall():
        columns = sorted(row[1] for row in conn.execute(f"PRAGMA table_info({table})"))
        values = ", ".join(f"quote({column})" for column in columns)
        rows = conn.execute(f"SELECT {values} FROM {table}").fetchall()
        tables[table] = (columns, {tuple(zip(columns, row)) for row in rows})
    order = [row[1] for row in conn.execute("PRAGMA table_info(exchanges)")]
    integrity = [row[0] for row in conn.execute("PRAGMA integrity_check")]
    violations = conn.execute("PRAGMA foreign_key_check").fetchall()
    conn.close()
    return tables, order, integrity, violations


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("released", help="spidertrond of a published release")
    parser.add_argument("new", help="spidertrond built from the tree under test")
    parser.add_argument("--keep", action="store_true", help="keep the temporary directory")
    args = parser.parse_args()

    work = tempfile.mkdtemp(prefix="spidertron-upgrade-")
    target = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    port = target.server_address[1]
    failures = []
    try:
        released = Daemon(os.path.abspath(args.released), work, "released")
        try:
            for n in range(12):
                released.fetch(port, f"/page/{n}?q={n}")
            assert released.fetch(port, "/large/1") == LARGE and released.fetch(port, "/large/2") == LARGE
            released.fetch(port, "/missing")
            # Passive checks and their findings follow a capture.
            time.sleep(1.5)
            written = len(released.exchanges()[1])
            version = released.status.get("version", "unknown")
        finally:
            released.stop()
        before, order_before, _, _ = snapshot(os.path.join(work, "project.db"))
        print(f"released {version}: {written} exchanges in {len(before)} tables")
        if written != 15:
            failures.append(f"the released daemon recorded {written} of 15 exchanges")

        started = time.monotonic()
        new = Daemon(os.path.abspath(args.new), work, "new")
        try:
            print(f"new {new.status.get('version', 'unknown')}: ready after {time.monotonic() - started:.2f} s")
            project, listed = new.exchanges()
            if len(listed) != written:
                failures.append(f"the new daemon lists {len(listed)} of {written} exchanges")
            for item in listed:
                if item["path"].startswith("/large"):
                    detail = api(new.api_port, f"/api/projects/{project}/exchanges/{item['id']}")
                    if not base64.b64decode(detail["resp_raw_base64"]).endswith(LARGE):
                        failures.append(f"the response of {item['path']} changed")
            after, order_after, integrity, violations = snapshot(os.path.join(work, "project.db"))
            assert new.fetch(port, "/page/after") and new.fetch(port, "/large/after") == LARGE
            time.sleep(1.5)
            if len(new.exchanges()[1]) != written + 2:
                failures.append("the new daemon did not record two further exchanges")
        finally:
            new.stop()

        for table, (columns, rows) in before.items():
            if table == "node_meta":
                continue
            if table not in after:
                failures.append(f"table {table} is gone")
                continue
            kept = {tuple(pair for pair in row if pair[0] in columns) for row in after[table][1]}
            if missing := len(rows - kept):
                failures.append(f"{missing} of {len(rows)} rows of {table} changed or are gone")
        if integrity != ["ok"]:
            failures.append(f"integrity check: {integrity[:3]}")
        if violations:
            failures.append(f"{len(violations)} foreign key violations")
        first = min(index for index, column in enumerate(order_after) if column in MESSAGE_COLUMNS)
        if not all(column in MESSAGE_COLUMNS for column in order_after[first:]):
            failures.append("a column of exchanges is declared after a message column")
        print("exchanges columns:", "unchanged" if order_before == order_after else "reordered")
        for line in open(new.log_path):
            if line.startswith("spidertron-store:"):
                print(line.rstrip())
    finally:
        target.shutdown()
        if args.keep:
            print("kept", work)
        else:
            shutil.rmtree(work, ignore_errors=True)
    for failure in failures:
        print("FAILED:", failure)
    print("release upgrade:", "FAILED" if failures else "ok")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
