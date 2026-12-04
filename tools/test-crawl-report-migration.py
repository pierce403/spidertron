"""Run the saved-report migration against the disposable SPIDERTRON_TEST_PG_URL."""
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener


def verify(binary, database_url):
    project = "crawl-migration-" + secrets.token_hex(8)
    token = secrets.token_hex(24)
    http = build_opener(ProxyHandler({}))
    hits = []
    entered, resume = Event(), Event()

    class Site(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            hits.append(self.path)
            if self.path == "/held":
                entered.set()
                resume.wait(10)
            pages = {
                "/held": b"Done",
                "/section/": b"<a href='nested/'>Next</a>",
                "/section/nested/": b"<a href='last'>Next</a>",
                "/section/nested/last": b"<input type=password>",
                "/existing/": b"Existing page",
            }
            body = pages.get(self.path, b"Missing")
            self.send_response(200 if self.path in pages else 404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def api(origin, path, payload=None):
        data = None if payload is None else json.dumps(payload).encode()
        req = Request(origin + path, data=data, headers={
            "Authorization": "Bearer " + token, "Content-Type": "application/json",
        })
        with http.open(req, timeout=10) as response:
            return json.load(response)

    with ExitStack() as cleanup:
        tmp = Path(cleanup.enter_context(tempfile.TemporaryDirectory()))
        db = tmp / "source.db"
        env = dict(os.environ, HOME=str(tmp), SPIDERTRON_TOKEN=token)
        env.pop("SPIDERTRON_DATABASE_URL", None)
        site = cleanup.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Site))
        Thread(target=site.serve_forever, daemon=True).start()
        cleanup.callback(site.shutdown)

        def start(name, postgres=False):
            log = tmp / (name + ".log")
            output = cleanup.enter_context(log.open("wb"))
            process_env = dict(env, SPIDERTRON_DATABASE_URL=database_url) if postgres else env
            proc = subprocess.Popen([
                binary, "--db", db, "--project", project, "--no-auto-update",
                "--api-addr", "127.0.0.1:0", "--proxy-addr", "127.0.0.1:0",
            ], cwd=tmp, env=process_env, stdout=output, stderr=output)

            def stop():
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=10)

            cleanup.callback(stop)
            for _ in range(200):
                match = re.search(rb"api=(http://127\.0\.0\.1:\d+)", log.read_bytes())
                if match:
                    return stop, match[1].decode()
                assert proc.poll() is None, "daemon exited during startup"
                time.sleep(.05)
            raise RuntimeError("daemon startup timed out")

        def run_job(origin, action, payload):
            pid = api(origin, "/api/projects")["active_project_id"]
            route = f"/api/projects/{pid}/quickscan"
            job = api(origin, f"/api/projects/{pid}/{action}", payload)
            for _ in range(200):
                job = api(origin, route + "/" + job["id"])
                if job["status"] != "running":
                    break
                time.sleep(.05)
            assert job["status"] == "completed", job["status"]
            return pid, job

        target = f"http://127.0.0.1:{site.server_port}"
        def crawl(origin, path):
            return run_job(origin, "quickscan", {"target": target + path, "mode": "crawl", "max_depth": 2})

        stop, origin = start("source")
        src, job = crawl(origin, "/section/")
        assert job["pages_by_depth"] == [1, 1, 1]
        samples = job["page_samples_by_depth"]
        last_id = samples[2][0]["exchange_id"]
        raw = api(origin, f"/api/projects/{src}/exchanges/{last_id}")["resp_raw_base64"]
        observed = list(hits)
        _, audit = run_job(origin, "sitemap/audit", {"node_id": target + "/section/nested", "audit_level": "passive"})
        assert hits == observed and audit["audit_requests_sent"] == 0
        def findings_at(node, pid):
            return [f for f in api(node, f"/api/projects/{pid}/findings") if f["rule_id"] == "passive.cleartext_password_form"]
        findings = findings_at(origin, src)
        assert len(findings) == 1 and findings[0]["exchange_id"] == last_id
        # A later job must not rewrite a finished crawl's response or coverage evidence.
        with sqlite3.connect(db) as fixture:
            fixture.execute("CREATE TABLE fixture_completed_updates(job_id TEXT)")
            fixture.execute("CREATE TRIGGER fixture_record_updates AFTER UPDATE ON crawl_reports WHEN old.status='completed' "
                            "BEGIN INSERT INTO fixture_completed_updates VALUES (old.job_id); END")
        ids = {job["id"], audit["id"]}
        for _ in range(100):
            _, repeat = run_job(origin, "sitemap/audit", {"node_id": target + "/section/nested", "audit_level": "passive"})
            ids.add(repeat["id"])
        route = f"/api/projects/{src}/quickscan"
        with sqlite3.connect(db) as fixture:
            assert fixture.execute("SELECT COUNT(*) FROM fixture_completed_updates").fetchone() == (0,)
        assert len(ids) == 102 and {item["id"] for item in api(origin, route)} == ids
        assert api(origin, route + "/" + job["id"]) == job and hits == observed
        def check_recent(origin, route):
            all_reports = api(origin, route)
            for count in (1, 30, 100):
                assert api(origin, route + f"?recent={count}") == all_reports[:count]
            for invalid in (0, 101):
                try:
                    api(origin, route + f"?recent={invalid}")
                except HTTPError as error:
                    assert error.code == 400
                else:
                    raise AssertionError("invalid recent count accepted")
        check_recent(origin, route)
        stop()
        # Exercise an existing database created before report timestamps were indexed.
        with sqlite3.connect(db) as fixture:
            fixture.execute("DROP INDEX idx_crawl_reports_recent")
            fixture.execute("ALTER TABLE crawl_reports DROP COLUMN created_at_ms")
        stop, origin = start("source-restarted")
        assert {item["id"] for item in api(origin, route)} == ids
        assert api(origin, route + "/" + job["id"]) == job and hits == observed
        check_recent(origin, route)
        with sqlite3.connect(db) as fixture:
            plan = fixture.execute("EXPLAIN QUERY PLAN SELECT job_id,report_json FROM crawl_reports WHERE project_id=? "
                                   "ORDER BY created_at_ms DESC,job_id DESC LIMIT ?", (src, 30)).fetchall()
            assert any("idx_crawl_reports_recent" in row[-1] for row in plan), plan
            assert fixture.execute("SELECT count(*) FROM crawl_reports WHERE created_at_ms IS NULL").fetchone() == (0,)
        other = api(origin, "/api/projects", {"name": "retention-isolation", "activate": False})["id"]
        assert api(origin, f"/api/projects/{other}/quickscan") == []
        assert api(origin, f"/api/projects/{other}/quickscan?recent=30") == []
        try:
            api(origin, f"/api/projects/{other}/quickscan/" + job["id"])
        except HTTPError as error:
            assert error.code == 404
        else:
            raise AssertionError("another project opened the archived crawl")
        stop()

        stop, origin = start("existing", postgres=True)
        dst, existing = crawl(origin, "/existing/")
        stop()
        before = list(hits)
        result = subprocess.run([
            binary, "--db", db, "--no-auto-update", "--migrate-to-postgres", database_url,
        ], cwd=tmp, env=env, capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, "one-shot database migration failed"
        report = json.loads(result.stdout.split(" -> PostgreSQL: ", 1)[1])
        assert (report["quickscan_reports"], report["crawl_depth_captures"]) == (102, 3)

        _, origin = start("migrated", postgres=True)
        assert api(origin, "/api/status")["storage_backend"] == "postgres"
        route = f"/api/projects/{dst}/quickscan/"
        assert {item["id"] for item in api(origin, route.rstrip("/"))} == ids | {existing["id"]}
        check_recent(origin, route.rstrip("/"))
        assert api(origin, route + existing["id"]) == existing
        saved = api(origin, route + job["id"])
        assert saved["project_id"] == dst != src and saved["pages_by_depth"] == [1, 1, 1]
        imported_audit = api(origin, route + audit["id"])
        assert imported_audit == dict(audit, project_id=dst)
        imported_findings = findings_at(origin, dst)
        assert len(imported_findings) == 1
        assert imported_findings[0]["id"] == findings[0]["id"] and imported_findings[0]["exchange_id"] == last_id
        for depth, group in enumerate(saved["page_samples_by_depth"]):
            sample = group[0]
            page = api(origin, route + job["id"] + f"/pages/{depth}?limit=1")["pages"][0]
            assert sample["exchange_id"] == page["exchange_id"] == samples[depth][0]["exchange_id"]
            assert sample["sequence_num"] == page["sequence_num"] > samples[depth][0]["sequence_num"]
        assert api(origin, f"/api/projects/{dst}/exchanges/{last_id}")["resp_raw_base64"] == raw
        assert hits == before
        blocked = api(origin, route.rstrip("/"), {"target": target + "/held", "mode": "crawl", "max_pages": 1, "max_depth": 0})
        try:
            assert entered.wait(5), "target never received held request"
            _, newer = run_job(origin, "sitemap/audit", {"node_id": target + "/section/nested", "audit_level": "passive"})
            recent = api(origin, route.rstrip("/") + "?recent=1")
            assert [(r["id"], r["status"]) for r in recent] == [(newer["id"], "completed"), (blocked["id"], "running")]
        finally:
            resume.set()
        for _ in range(200):
            if api(origin, route + blocked["id"])["status"] != "running":
                break
            time.sleep(.05)
        assert [r["id"] for r in api(origin, route.rstrip("/") + "?recent=1")] == [newer["id"]]
        assert hits == before + ["/held"]
        print("Reopened 102 SQLite reports after restart and all 103 PostgreSQL reports after migration, with the remapped depth links, branch finding and original response bytes intact.")


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve(), os.environ["SPIDERTRON_TEST_PG_URL"])
