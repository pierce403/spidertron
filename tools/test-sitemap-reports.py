#!/usr/bin/env python3
"""Exercise the built Site Map UI with a local daemon, Chromium and a synthetic HTTP site."""

import argparse
import asyncio
import base64
import csv
import gzip
import io
from contextlib import ExitStack, asynccontextmanager
from functools import partial
from http.server import BaseHTTPRequestHandler, SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
from threading import Thread
import time
import zlib
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

import websockets


DIST = Path(__file__).resolve().parents[1] / "ui" / "dist"
HTTP = build_opener(ProxyHandler({}))


def request(url, token="", payload=None, method=None):
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"} if token else {}
    body = None if payload is None else json.dumps(payload).encode()
    with HTTP.open(Request(url, data=body, headers=headers, method=method), timeout=5) as response:
        return json.load(response)


def wait_for(read, description, timeout=20):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        value = read()
        if value:
            return value
        time.sleep(0.1)
    raise AssertionError(f"Timed out waiting for {description}")


@asynccontextmanager
async def site_map(tab):
    async with websockets.connect(tab["webSocketDebuggerUrl"]) as socket:
        sequence = 0

        async def evaluate(expression):
            nonlocal sequence
            sequence += 1
            await socket.send(json.dumps({"id": sequence, "method": "Runtime.evaluate",
                                         "params": {"expression": expression, "returnByValue": True}}))
            while True:
                message = json.loads(await asyncio.wait_for(socket.recv(), timeout=5))
                if message.get("id") == sequence:
                    result = message["result"]
                    if "exceptionDetails" in result:
                        raise AssertionError(result["exceptionDetails"]["text"])
                    return result["result"].get("value")

        async def until(expression, description):
            for _ in range(150):
                if await evaluate(expression):
                    return
                await asyncio.sleep(0.1)
            status = await evaluate("document.querySelector('.toolbar .pill')?.parentElement?.innerText")
            raise AssertionError(f"Timed out waiting for {description}; visible job: {status}")

        nav = "document.querySelector('button[title*=\"Site Map\"]')"
        await until(f"{nav} !== null", "Site Map navigation")
        await evaluate(f"{nav}.click()")
        yield evaluate, until



async def check_menu_keyboard(tab, evaluate, until, endpoint):
    row = f"{endpoint}.closest('.tree-row')"
    await evaluate(f"{row}.focus()")
    async with websockets.connect(tab["webSocketDebuggerUrl"]) as socket:
        async def press(key, code, modifiers=0):
            down = "keyDown" if key == "Enter" else "rawKeyDown"
            for seq, event in enumerate((down, "keyUp"), 1):
                params = {"type": event, "key": key, "code": key, "windowsVirtualKeyCode": code,
                          "modifiers": modifiers}
                if event == "keyDown":
                    params["text"] = "\r"
                await socket.send(json.dumps({"id": seq, "method": "Input.dispatchKeyEvent", "params": params}))
                while True:
                    response = json.loads(await asyncio.wait_for(socket.recv(), timeout=5))
                    if response.get("id") == seq:
                        assert "error" not in response, response
                        break

        async def focused(label):
            await until(f"document.activeElement?.textContent.trim() === {json.dumps(label)}",
                        "keyboard focus on " + label)

        await press("F10", 121, modifiers=8)
        await focused("Audit passive")
        await press("ArrowUp", 38)
        await focused("View saved reports")
        await press("ArrowDown", 40)
        await focused("Audit passive")
        await press("End", 35)
        await focused("View saved reports")
        await press("Home", 36)
        await focused("Audit passive")
        await press("Escape", 27)
        await until(f"document.activeElement === {row} && !document.querySelector('[role=menu]')",
                    "dismissed menu and restored endpoint focus")
        await press("F10", 121, modifiers=8)
        await focused("Audit passive")
        await press("Enter", 13)


VIEWPORT_FIXTURE = Path(__file__).with_name("fixtures") / "sitemap-viewport.js"


async def inspect_large_tree(tab):
    async with websockets.connect(tab["webSocketDebuggerUrl"]) as socket:
        sequence = 0

        async def command(method, **params):
            nonlocal sequence
            sequence += 1
            await socket.send(json.dumps({"id": sequence, "method": method, "params": params}))
            while True:
                reply = json.loads(await asyncio.wait_for(socket.recv(), timeout=90))
                if reply.get("id") == sequence:
                    assert "error" not in reply, reply.get("error")
                    return reply["result"]

        async def retained_heap():
            await command("HeapProfiler.collectGarbage")
            return (await command("Runtime.getHeapUsage"))["usedSize"]

        for _ in range(200):
            ready = await command("Runtime.evaluate", expression="""!!document.querySelector('button[title*="Site Map"]')""")
            if ready.get("result", {}).get("value"):
                break
            await asyncio.sleep(.05)
        else:
            raise AssertionError("Site Map navigation unavailable")

        before = await retained_heap()
        result = await command("Runtime.evaluate", expression=VIEWPORT_FIXTURE.read_text(), awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in result:
            raise AssertionError(result["result"].get("description", result["exceptionDetails"]["text"]))
        metrics = result["result"]["value"]
        metrics["heapBefore"] = before
        metrics["heapAfterCollapse"] = await retained_heap()
        await command("Runtime.evaluate", expression="""document.querySelector('button[title*="HTTP History"]').click()""")
        for _ in range(100):
            state = await command("Runtime.evaluate", expression="!document.querySelector('.tree-list')")
            if state["result"]["value"]:
                break
            await asyncio.sleep(.05)
        else:
            raise AssertionError("Tree stayed mounted after leaving Site Map")
        await asyncio.sleep(1)
        metrics["heapAfterLeaving"] = await retained_heap()
        print(json.dumps(metrics), flush=True)


def inspect_large_tree_webkit(url):
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("WebKit2", "4.1")
    from gi.repository import GLib, Gtk, WebKit2
    window = Gtk.Window()
    window.set_default_size(1280, 840)
    web = WebKit2.WebView.new_with_context(WebKit2.WebContext.new_ephemeral())
    window.add(web)
    outcome = []

    def loaded(view, event):
        if event == WebKit2.LoadEvent.FINISHED:
            script = VIEWPORT_FIXTURE.read_text().strip().rstrip(";")
            wrapped = "void (" + script + ").then(x => document.title='fixture:' + JSON.stringify(x), e => document.title='error:' + String(e))"
            view.evaluate_javascript(wrapped, -1, None, None, None, None, None)

    def titled(view, _property):
        title = view.get_title() or ""
        if title.startswith(("fixture:", "error:")):
            outcome.append(title)
            Gtk.main_quit()

    web.connect("load-changed", loaded)
    web.connect("notify::title", titled)
    timer = GLib.timeout_add_seconds(90, Gtk.main_quit)
    window.show_all()
    try:
        web.load_uri(url)
        Gtk.main()
    finally:
        if outcome:
            GLib.source_remove(timer)
        window.destroy()
    assert outcome and outcome[0].startswith("fixture:"), outcome or "WebKitGTK fixture timed out"
    print(outcome[0][8:], flush=True)


async def inspect(tab, target, hits, arrivals, empty_project_id):
    async with site_map(tab) as (evaluate, until):
        await until("!!document.querySelector('.tree-row:not([aria-expanded])')", "previously captured root without children")
        first_arrival = len(arrivals)
        await evaluate("""(() => {
          const field = document.querySelector('input[placeholder^="Domain or URL"]');
          field.value = TARGET;
          field.dispatchEvent(new Event('input'));
          const form = field.form;
          for (const label of form.querySelectorAll('label')) {
            const name = label.textContent.trim();
            const input = label.querySelector('input,select');
            if (input?.tagName === 'SELECT' && input.querySelector('option[value="crawl"]')) {
              input.value = 'crawl'; input.dispatchEvent(new Event('change'));
            } else if (name === 'Depth' || name === 'Req/s') {
              input.value = name === 'Depth' ? '2' : '5.5'; input.dispatchEvent(new Event('input'));
            }
          }
        })()""".replace('TARGET', json.dumps(target)))
        submit = """document.querySelector('input[placeholder^="Domain or URL"]').form.querySelector('button[type=submit]')"""
        project = """document.querySelector('select[aria-label="Active Project"]')"""
        await until(f"Boolean({project}?.value) && !{submit}.disabled", "project and Quickscan button ready")
        await evaluate(f"{submit}.click()")
        await until("document.querySelector('.toolbar .pill.ok')?.textContent.trim() === 'COMPLETED'", "completed crawl")
        times = arrivals[first_arrival:]
        assert len(times) >= 10, times
        elapsed = times[-1] - times[0]
        assert elapsed >= (len(times) - 1) / 5.5 - 0.2, (elapsed, len(times))
        saved_rate = "document.querySelector('.job-rate')?.textContent.trim()"
        assert await evaluate(saved_rate) == "Job rate limit 5.5 req/s"
        await evaluate("""(() => {
          const field = document.querySelector('label[title] input[step="0.1"]');
          field.value = '17.5'; field.dispatchEvent(new Event('input'));
        })()""")
        assert await evaluate(saved_rate) == "Job rate limit 5.5 req/s"
        print(f"Desktop crawl received {len(times)} GETs over {elapsed:.2f}s at the saved 5.5 req/s limit.")
        await evaluate("document.querySelector('.crawl-depth-report summary').click()")
        table = "Array.from(document.querySelectorAll('.crawl-depth-report tbody tr'), row => [Number(row.cells[0].innerText), Number(row.cells[1].innerText)])"
        rows = await evaluate(table)
        assert rows == [[0, 2], [1, 1], [2, 1]], rows
        statuses = await evaluate("Array.from(document.querySelectorAll('.crawl-depth-report tbody tr'), row => row.cells[2].innerText.trim())")
        assert statuses == ["200 × 2", "200 × 1", "403 × 1"], statuses
        breakdown = await evaluate("document.querySelector('.crawl-capture-counts').innerText")
        assert "navigation pages 4" in breakdown and "discovery metadata 6" in breakdown and "other metadata 0" in breakdown, breakdown
        before_inspection = list(hits)
        samples = ".crawl-depth-report tbody tr:last-child button"
        assert await evaluate(f"document.querySelectorAll('{samples}').length") == 1
        await evaluate(f"document.querySelector('{samples}').click()")
        await until("[...document.querySelectorAll('.code-view')].some(el => el.textContent.includes('GET /grandchild '))",
                    "depth-two request in History")
        await until("[...document.querySelectorAll('.code-view')].some(el => el.textContent.includes('/too-deep'))",
                    "depth-two response in History")
        await evaluate("""document.querySelector('button[title*="Site Map"]').click()""")
        await until("Boolean(document.querySelector('.crawl-depth-report'))", "return to saved crawl report")
        assert hits == before_inspection
        action = "[...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'Open crawl report')"
        await evaluate(f"{action}.click()")
        await until("Boolean(document.querySelector('.saved-report-depth[open]'))", "expanded saved report depth table")
        assert await evaluate(table) == rows
        assert await evaluate("Array.from(document.querySelectorAll('.saved-report-depth tbody tr'), row => row.cells[2].innerText.trim())") == statuses
        assert await evaluate("document.querySelector('.saved-report-depth .crawl-capture-counts').innerText") == breakdown
        depth_two = "document.querySelector('.saved-report-depth tbody tr:last-child .crawl-depth-pages')"
        await evaluate(f"{depth_two}.querySelector('summary').click()")
        await until(f"{depth_two}.querySelector('li')?.innerText.includes('403 · GET ' + {json.dumps(target + '/grandchild')})", "indexed depth-two URL in the opened report")
        await evaluate(f"{depth_two}.querySelector('li button').click()")
        await until("[...document.querySelectorAll('.code-view')].some(el => el.textContent.includes('GET /grandchild '))", "indexed request in History")
        await until("[...document.querySelectorAll('.code-view')].some(el => el.textContent.includes('/too-deep'))", "indexed response in History")
        await evaluate("""document.querySelector('button[title*="Site Map"]').click()""")
        await until("Boolean(document.querySelector('.toolbar .pill.ok'))", "Site Map after opening saved report evidence")
        assert hits == before_inspection
        print("Open crawl report displayed all three depths and reopened the saved depth-two HTTP 403 in History without target requests.")
        report = "document.querySelector('.toolbar .pill.ok')?.parentElement"
        selector = f"{report}.querySelector('select')"
        crawl_id = await evaluate(f"{selector}.options[1].value")
        before_audit = list(hits)
        endpoint = """document.querySelector('.tree-label[title$="/mapped"]')"""
        await reveal_tree_label(evaluate, until, endpoint)
        passive_button = "[...document.querySelectorAll('[role=menuitem]')].find(item => item.textContent.trim() === 'Audit passive')"
        await check_menu_keyboard(tab, evaluate, until, endpoint)
        await until(f"{report}?.innerText.includes('selected passive audit')", "completed endpoint audit")
        assert await evaluate(saved_rate) == "Stored responses only"
        assert not await evaluate("Boolean(document.querySelector('.crawl-depth-report'))")
        await evaluate(f"(() => {{ const select = {selector}; select.value = {json.dumps(crawl_id)}; "
                       "select.dispatchEvent(new Event('change')); })()")
        await until("Boolean(document.querySelector('.crawl-depth-report summary'))", "saved crawl report")
        await evaluate("document.querySelector('.crawl-depth-report summary').click()")
        assert await evaluate(saved_rate) == "Job rate limit 5.5 req/s"
        assert await evaluate(table) == rows
        await evaluate(f"document.querySelector('{samples}').click()")
        await until("[...document.querySelectorAll('.code-view')].some(el => el.textContent.includes('GET /grandchild '))",
                    "older selected report's exchange in History")
        await evaluate("""document.querySelector('button[title*="Site Map"]').click()""")
        await until(f"{selector}?.value === {json.dumps(crawl_id)}", "older report still selected on return")
        await evaluate("document.querySelector('.crawl-depth-report summary').click()")
        assert await evaluate(table) == rows
        assert hits == before_audit
        print("Chromium opened the endpoint menu with Shift+F10, traversed and dismissed it, restored row focus, and launched an endpoint passive audit with Enter. No target requests were sent.")
        await evaluate(f"(() => {{ const select = {selector}; select.value = ''; "
                       "select.dispatchEvent(new Event('change')); })()")
        await until(f"{report}?.innerText.includes('selected passive audit')", "follow latest report")
        # A project change made while Site Map is unmounted must clear the old selection.
        await evaluate(f"(() => {{ const select = {selector}; select.value = {json.dumps(crawl_id)}; "
                       "select.dispatchEvent(new Event('change')); })()")
        await until("Boolean(document.querySelector('.crawl-depth-report summary'))", "selected crawl before project switch")
        await evaluate("document.querySelector('.crawl-depth-report summary').click()")
        await evaluate(f"document.querySelector('{samples}').click()")
        await until("[...document.querySelectorAll('.code-view')].some(el => el.textContent.includes('GET /grandchild '))",
                    "saved exchange before project switch")
        projects = """document.querySelector('select[aria-label="Active Project"]')"""
        original_project = await evaluate(f"{projects}.value")
        async def switch_project(project_id):
            await evaluate(f"(() => {{ const select = {projects}; select.value = {json.dumps(project_id)}; "
                           "select.dispatchEvent(new Event('change')); })()")
        await switch_project(empty_project_id)
        await until("!document.querySelector('.code-view')?.textContent.includes('GET /grandchild ')", "empty project history")
        await evaluate("""document.querySelector('button[title*="Site Map"]').click()""")
        await until("document.querySelector('.toolbar input[placeholder]') && !document.querySelector('.crawl-depth-report')",
                    "empty project Site Map")
        await switch_project(original_project)
        await until(f"{report}?.innerText.includes('selected passive audit') && {selector}.value === ''",
                    "returning project follows latest")
        # Repeat the same passive audit to distinguish duplicate signals from a clean response.
        first_job_id = await evaluate(f"{selector}.options[1].value")
        await evaluate(f"{endpoint}.closest('.tree-row').dispatchEvent(new MouseEvent('contextmenu', {{bubbles:true, cancelable:true}}))")
        await until(f"Boolean({passive_button}) && !{passive_button}.disabled", "enabled passive audit action")
        await evaluate(f"{passive_button}.click()")
        try:
            await until(f"{selector}?.options[1]?.value !== {json.dumps(first_job_id)} && Boolean({report})", "second audit completed")
        except AssertionError as exc:
            state = await evaluate("Array.from(document.querySelectorAll('.toolbar select option'), opt => [opt.value,opt.textContent])")
            raise AssertionError(f"First audit {first_job_id}, visible reports {state}") from exc
        await evaluate("document.querySelector('.passive-evidence summary').click()")
        family = "[...document.querySelectorAll('.passive-evidence section')].find(s => s.querySelector('strong').textContent === 'passive.security_headers')"
        await until(f"{family}?.querySelector('button') && {family}.innerText.includes('duplicates suppressed')", "recorded header check")
        await evaluate(f"{family}.querySelector('.page-header-checks summary').click()")
        outcomes = await evaluate(f"Array.from({family}.querySelectorAll('.page-header-checks li'), item => item.innerText.trim())")
        assert outcomes == ["Content Security Policy header · Signal detected", "Frame protection · Signal detected",
                            "MIME sniffing protection · No signal"], outcomes
        await evaluate(f"{family}.querySelector('button').click()")
        await until("[...document.querySelectorAll('.code-view')].some(el => el.textContent.includes('GET /mapped '))", "original recorded request")
        assert hits == before_audit


async def inspect_storage_outcome(tab, status, reason):
    async with site_map(tab) as (evaluate, until):
        badge = "document.querySelector('.toolbar .pill')"
        await until(f"{badge}?.textContent.trim() === {json.dumps(status.upper())}", "stored audit status")
        if reason:
            assert reason in await evaluate(f"{badge}.parentElement.innerText")


def check_report_write_failure(project, token, target, database, hits):
    route = project + "/quickscan"
    options = {"target": target + "/child", "mode": "crawl", "max_pages": 1, "max_depth": 0}
    before = list(hits)
    with sqlite3.connect(database) as db:
        db.execute("CREATE TRIGGER reject_report_start BEFORE INSERT ON crawl_reports BEGIN SELECT RAISE(FAIL,'fixture report insertion'); END")
        try:
            request(route, token, options)
        except HTTPError as exc:
            assert "fixture report insertion" in exc.read().decode()
        else:
            raise AssertionError("job started without storage")
        finally:
            db.execute("DROP TRIGGER reject_report_start")
        assert hits == before
        db.execute("CREATE TRIGGER reject_report_completion BEFORE UPDATE ON crawl_reports WHEN new.status='completed' BEGIN SELECT RAISE(FAIL,'fixture report completion'); END")
        try:
            job = request(route, token, options)
            report_url = route + "/" + job["id"]
            wait_for(lambda: request(report_url, token)["status"] != "running", "failed report write")
            report = request(report_url, token)
            assert report["status"] == report["phase"] == "incomplete" and "fixture report completion" in report["error_text"]
            stored = db.execute("SELECT report_json FROM crawl_reports WHERE job_id=?", (job["id"],)).fetchone()
            assert json.loads(stored[0]) == report
        finally:
            db.execute("DROP TRIGGER reject_report_completion")
    assert hits[len(before):] == ["/child"]


def check_finding_write_failure(project, token, node_id, database, tab):
    def audit(expected_status):
        queued = request(project + "/sitemap/audit", token, {"audit_level": "passive", "node_id": node_id})
        url = project + "/quickscan/" + queued["id"]
        wait_for(lambda: request(url, token)["status"] != "running", "local passive audit")
        result = request(url, token)
        assert result["status"] == result["phase"] == expected_status, result
        assert result["finished_at_ms"] is not None
        if expected_status == "incomplete":
            assert "Passive finding storage errors" in result["error_text"]
        else:
            assert not result["error_text"]
        assert result["audit_requests_sent"] == 0
        asyncio.run(inspect_storage_outcome(tab, expected_status, result["error_text"]))
        return next(row for row in result["passive_check_coverage"] if row["check_id"] == "passive.security_headers")

    # Only the disposable fixture database is modified. Both audits read the same saved response.
    with sqlite3.connect(database) as db:
        db.execute("CREATE TRIGGER fixture_write_failure BEFORE INSERT ON findings "
                   "BEGIN SELECT RAISE(ABORT, 'fixture write failure'); END")
        try:
            failed = audit("incomplete")
        finally:
            db.execute("DROP TRIGGER fixture_write_failure")
    assert failed["storage_errors"] == failed["signals_detected"] > 0, failed
    assert failed["findings_suppressed"] == failed["findings_created"] == 0
    recovered = audit("completed")
    assert recovered["findings_created"] == failed["storage_errors"] and recovered["storage_errors"] == 0
    assert recovered["recent_responses"][0]["exchange_id"] == failed["recent_responses"][0]["exchange_id"]
    assert failed["recent_responses"][0]["storage_errors"] == failed["storage_errors"]
    print(f"Reported {failed['storage_errors']} failed writes and stored all {recovered['findings_created']} findings on retry.")


def check_response_selection(project, token, target, hits, tab, database, cli):
    origin = urlsplit(target)
    def capture(path):
        result = request(project + "/replay/oneshot", token, {
            "target_host": origin.hostname, "target_port": origin.port,
            "raw_request_text": f"GET {path} HTTP/1.1\r\nHost: {origin.netloc}\r\nConnection: close\r\n\r\n",
        })
        return result["exchange"]

    section = "/response-check"
    good = capture(section + "/ok")
    older = capture(section + "/mixed")
    assert good["status_code"] == older["status_code"] == 200
    for path in (section + "/mixed", section + "/closed", section + "/closed", "/response-check-sibling/closed"):
        assert capture(path)["status_code"] is None

    no_content = capture(section + "/no-content")
    assert no_content["status_code"] == 204 and no_content["resp_len"] > 0
    # Simulate metadata-only records in the isolated project. Keep an older usable /ok response.
    metadata_only = [capture(section + path) for path in ("/metadata", "/ok")]
    with sqlite3.connect(database) as db:
        for exchange in metadata_only:
            assert exchange["status_code"] == 200
            assert db.execute("UPDATE exchanges SET resp_raw = X'', resp_len = 0 WHERE id = ?",
                              (exchange["id"],)).rowcount == 1

    before = list(hits)
    jobs_before = len(request(project + "/quickscan", token))
    audit_url = project + "/sitemap/audit"
    try:
        unexpected = request(audit_url, token, {"node_id": target + section + "/metadata", "audit_level": "passive"})
    except HTTPError as error:
        assert error.code == 400
        assert "1 with a status but no captured response bytes" in json.load(error)["error"]
    else:
        url = project + "/quickscan/" + unexpected["id"]
        wait_for(lambda: request(url, token)["status"] != "running", "metadata-only control")
        result = request(url, token)
        raise AssertionError(("Metadata-only audit started", result["status"], result["audit_items_done"],
                              result["passive_responses_submitted"], result["passive_check_coverage"]))
    try:
        request(audit_url, token, {"node_id": target + section + "/closed", "audit_level": "passive"})
    except HTTPError as error:
        assert error.code == 400
        body = json.load(error)
        assert "HTTP response status" in body["error"] and "2 in-scope request records" in body["error"], body
    else:
        raise AssertionError("A response-less endpoint unexpectedly started an audit")
    assert len(request(project + "/quickscan", token)) == jobs_before
    job = request(audit_url, token, {"node_id": target + section, "audit_level": "passive"})
    url = project + "/quickscan/" + job["id"]
    wait_for(lambda: request(url, token)["status"] != "running", "mixed-response branch audit")
    result = request(url, token)
    assert result["status"] == "completed" and result["audit_requests_sent"] == 0
    assert result["selected_records_without_status"] == 3
    assert result["selected_records_without_response_bytes"] == 2
    assert result["audit_items_done"] == result["passive_responses_submitted"] == 3
    for check in result["passive_check_coverage"]:
        assert {item["exchange_id"] for item in check["recent_responses"]} == {good["id"], older["id"], no_content["id"]}
    family = next(check for check in result["passive_check_coverage"] if check["check_id"] == "passive.security_headers")
    observations = {row["exchange_id"]: row["page_header_checks"] for row in family["recent_responses"]}
    assert observations[good["id"]] == {"missing_csp": False, "missing_clickjacking_protection": False,
                                        "missing_x_content_type_options": False}
    assert observations[older["id"]] == {"missing_csp": None, "missing_clickjacking_protection": None,
                                         "missing_x_content_type_options": True}
    assert all(value is None for value in observations[no_content["id"]].values())
    asyncio.run(inspect_storage_outcome(tab, "completed", "records without HTTP status 3"))
    asyncio.run(inspect_storage_outcome(tab, "completed", "status recorded without response bytes 2"))
    async def header_totals():
        async with site_map(tab) as (evaluate, until):
            await until("Boolean(document.querySelector('.header-outcome-totals'))", "whole-audit header counts")
            rows = await evaluate("Array.from(document.querySelectorAll('.header-outcome-totals tbody tr'), row => Array.from(row.cells, cell => cell.textContent.trim()))")
            assert ["MIME sniffing protection", "1", "1", "1"] in rows, rows
    asyncio.run(header_totals())
    if cli:
        cli_base = [str(cli), "--api-url", project.split("/api/projects/")[0], "--token", token]
        def report(*args):
            command = subprocess.run([*cli_base, *args], capture_output=True, text=True, timeout=15,
                cwd=database.parent, env={"HOME": str(database.parent), "SPIDERTRON_NO_AUTO_UPDATE": "1"})
            assert command.returncode == 0, command.stderr
            return command.stdout
        direct = report("sitemap-audit", target + section, "--audit-level", "passive")
        saved_id = re.search(r"Site Map audit (\S+) \[completed\]", direct).group(1)
        reopened = report("scan-report", saved_id)
        for output in (direct, reopened):
            for label in ("Excluded capture records without an HTTP status (3)",
                          "Excluded capture records with a status but no response bytes (2)",
                          "passive.security_headers responses=3",
                          "empty_csp across all responses (signal=0, no_signal=1, not_applicable=2)",
                          "csp_allows_unsafe_inline_script across all responses (signal=0, no_signal=1, not_applicable=2)",
                          "missing_csp across all responses (signal=0, no_signal=1, not_applicable=2)",
                          "missing_clickjacking_protection across all responses (signal=0, no_signal=1, not_applicable=2)",
                          "missing_x_content_type_options across all responses (signal=1, no_signal=1, not_applicable=1)"):
                assert label in output, (label, output)
        print("The CLI branch audit and its saved report agreed on three inspected responses, five unusable captures, and the applicable MIME-sniffing signal. Both used only stored traffic.")
    assert hits == before
    print("Protected HTML cleared all three page-header checks, JSON ran only MIME sniffing protection, and the header-only 204 had no applicable page checks.")
    print("Passive branch inspected three saved responses including HTTP 204, excluded two status-only captures and three records without status, and sent zero requests.")



def node_reports(project, token, node_id):
    return request(project + "/sitemap/reports?" + urlencode({"node_id": node_id}), token)


async def reveal_tree_label(evaluate, until, label):
    viewport = "document.querySelector('.tree-list')"
    await until(f"!!{viewport}?.querySelector('.tree-row')", "populated Site Map viewport")
    if await evaluate(f"!!({label})"):
        return
    await evaluate(f"{viewport}.scrollTop = 0")
    for _ in range(200):
        await asyncio.sleep(.035)
        if await evaluate(f"!!({label})"):
            return
        before = await evaluate(f"{viewport}.scrollTop")
        after = await evaluate(f"({viewport}.scrollTop += Math.max(28, {viewport}.clientHeight - 28), {viewport}.scrollTop)")
        if before == after:
            break
    await until(f"!!({label})", "recorded node after scrolling the Site Map")


async def open_node_reports(evaluate, until, node_id):
    label = f"[...document.querySelectorAll('.tree-label')].find(el => el.title === {json.dumps(node_id)})"
    await reveal_tree_label(evaluate, until, label)
    await evaluate(f"{label}.closest('.tree-row').dispatchEvent(new MouseEvent('contextmenu', {{bubbles:true}}))")
    action = "[...document.querySelectorAll('[role=menuitem]')].find(el => el.textContent.trim() === 'View saved reports')"
    await until(f"!!({action})", "node report history menu action")
    await evaluate(f"{action}.click()")
    await until("document.querySelector('.node-report-history tbody, .node-report-history .empty-state') !== null",
                "node report history")


async def check_busy_project_selection(tab, project, token, node_id, crawl_id, hits):
    async with site_map(tab) as (evaluate, until):
        selector = "document.querySelector('.toolbar .pill.ok')?.parentElement.querySelector('select')"
        await until(f"Array.from({selector}?.options ?? []).some(opt => opt.value === {json.dumps(crawl_id)})",
                    "historic crawl in project report list")
        async def select_report(job_id):
            await evaluate(f"(() => {{ const select = {selector}; select.value = {json.dumps(job_id)}; "
                           "select.dispatchEvent(new Event('change')); })()")
        await select_report(crawl_id)
        before = list(hits)
        def audit():
            job = request(project + "/sitemap/audit", token, {"node_id": node_id, "audit_level": "passive"})
            job_url = project + "/quickscan/" + job["id"]
            wait_for(lambda: request(job_url, token)["status"] == "completed", "passive audit update")
            return job["id"]
        for _ in range(31):
            newest = audit()
        await until(f"{selector}?.options[1]?.value === {json.dumps(newest)}", "streamed audit completion")
        assert await evaluate(f"{selector}.value") == crawl_id, "newer audit updates displaced the selected crawl"
        assert await evaluate(f"{selector}.options.length") == 32  # Latest option, 30 recent jobs, selected crawl.
        assert await evaluate("Boolean(document.querySelector('.crawl-depth-report'))")
        await select_report("")
        newest = audit()
        await until(f"{selector}?.options[1]?.value === {json.dumps(newest)}", "following latest audit")
        assert await evaluate(f"{selector}.options.length") == 31
        assert hits == before
        print("The selected crawl survived 31 newer passive audits. Following latest restored the usual 30-job window. The audits generated no target traffic.")
        assert crawl_id not in await evaluate(f"[...{selector}.options].map(o=>o.value)")
        job_ids = {j["id"] for j in request(project + "/quickscan", token)}
        endpoint_rows = node_reports(project, token, node_id)
        assert newest in {j["id"] for j in endpoint_rows} and all(j["operation"] == "selected_audit" for j in endpoint_rows)
        assert all("audit_check_coverage" not in j and "seed_url" not in j for j in endpoint_rows)
        origin = node_id.rsplit("/", 1)[0] + "/"
        await open_node_reports(evaluate, until, node_id)
        dom_ids = "[...document.querySelectorAll('.node-report-history tr[data-job-id]')].map(row=>row.dataset.jobId)"
        assert await evaluate(dom_ids) == [j["id"] for j in endpoint_rows]
        await open_node_reports(evaluate, until, origin)
        await until(f"({dom_ids}).includes({json.dumps(crawl_id)})", "evicted domain crawl in the host history")
        assert newest not in await evaluate(dom_ids)
        button = f"document.querySelector('.node-report-history tr[data-job-id=\"{crawl_id}\"] button')"
        await evaluate(f"{button}.click()")
        await until(f"{selector}.value === {json.dumps(crawl_id)} && !!document.querySelector('.crawl-depth-report')",
                    "reopened the displaced domain crawl")
        counts = await evaluate("[...document.querySelectorAll('.crawl-depth-report tbody tr')].map(row=>Number(row.cells[1].textContent))")
        assert counts == [2, 1, 1] and hits == before
        assert {j["id"] for j in request(project + "/quickscan", token)} == job_ids
        assert await evaluate("performance.getEntriesByType('resource').some(r=>r.name.endsWith('/quickscan?recent=30'))")
        def toggle_button(label):
            return f"[...document.querySelectorAll('.toolbar button')].find(b => b.textContent.trim() === {json.dumps(label)})"
        await evaluate(toggle_button("Show all reports") + ".click()")
        await until(f"{selector}.options.length === {len(job_ids) + 1}", "complete project report list")
        await evaluate(toggle_button("Show recent reports") + ".click()")
        await until(f"{selector}.options.length === 32 && {selector}.value === {json.dumps(crawl_id)}", "recent list with selected archived crawl")
        assert await evaluate(f"{selector}.options[1].value") == newest, "an archived selection displaced the latest job"
        assert hits == before
        await select_report("")
        await evaluate("[...document.querySelectorAll('.tabs-row .tab-chip')].find(b=>b.textContent.trim().startsWith('Exchanges (')).click()")
        print("From the host context menu Chromium reopened an evicted crawl with depth counts [2, 1, 1]. The endpoint listed its own audits, with zero new jobs or target requests.")


def owasp_categories(evidence):
    assert evidence["edition"] == "OWASP Top 10:2025" and evidence["mapping_version"] == 1
    rows = evidence["categories"]
    assert [row["id"] for row in rows] == [f"A{i:02}" for i in range(1, 11)]
    return {row["id"]: row["rules"] for row in rows}


def check_job_exports(cli, project, token, work, other_pid, job_id, empty_job_id, finding):
    api = project.split("/api/projects/")[0]
    def run(*args):
        return subprocess.run([str(cli), "--api-url", api, "--token", token, *args], text=True,
            capture_output=True, cwd=work, timeout=15, env={"HOME": str(work), "SPIDERTRON_NO_AUTO_UPDATE": "1"})
    for selected, expected in [(job_id, [finding["id"]]), (empty_job_id, [])]:
        job = request(project + "/quickscan/" + selected, token)
        coverage = {"activity": "selected_audit", "status": "completed",
                    "passive_responses_submitted": job["passive_responses_submitted"], "audit_requests_sent": 0}
        assert coverage["passive_responses_submitted"] > 0
        coverage["passive_body_coverage"] = [
            {"check_id": row["check_id"], "responses_inspected": row["responses_inspected"],
             "bodies_incomplete": 0, "reasons": {"decode_failed": 0, "prefix_only": 0, "unsupported_encoding": 0},
             "reason_unavailable": 0} for row in job["passive_check_coverage"]
        ]
        for fmt in ("json", "sarif", "csv", "html"):
            path = work / f"report-{selected}.{fmt}"
            result = run("--json", "report", "--job-id", selected, "--format", fmt, "--redact", "--out", str(path))
            assert result.returncode == 0, result.stderr
            exported = json.loads(result.stdout)
            content = path.read_bytes().decode()
            assert content == exported["content"] and exported["findings_count"] == len(expected)
            assert exported["redacted"] and selected in exported["filename"]
            assert exported["scan_coverage"] == coverage
            if fmt == "json":
                bundle = json.loads(content)
                assert bundle["scan_coverage"] == coverage
                model = bundle["owasp_evidence"]
                rows = owasp_categories(model)
                assert request(project + "/quickscan/" + selected + "/owasp-evidence", token) == model
                header = next(row for row in job["passive_check_coverage"] if row["check_id"] == "passive.security_headers")
                for rule, counts in header["header_check_totals"].items():
                    assert rows["A02"]["passive." + rule]["header_observations"] == counts
                linked = [fid for rules in rows.values() for entry in rules.values() for fid in entry.get("exported_finding_ids", [])]
                assert len(linked) + model["unmapped_findings"] == len(expected) and set(linked) <= set(expected)
                assert not rows["A03"] and not rows["A09"]
                assert bundle["scan_job_id"] == selected and [f["id"] for f in bundle["findings"]] == expected
            elif fmt == "sarif":
                sarif = json.loads(content)["runs"][0]
                assert sarif["properties"]["scan_coverage"] == coverage
                assert sarif["properties"]["owasp_evidence"] == model
                assert sarif["properties"]["scan_job_id"] == selected
                assert [r["fingerprints"]["spidertronFindingId"] for r in sarif["results"]] == expected
            elif fmt == "csv":
                assert [r["id"] for r in csv.DictReader(io.StringIO(content))] == expected
            else:
                assert selected in content and (finding["title"] in content) == bool(expected)
                assert "Scan status <strong>completed</strong>" in content and "Activity selected audit" in content
                assert "Captured navigation pages" not in content and "No navigation page response" not in content
                assert "A02 Security Misconfiguration" in content and "No mapped evidence" in content
    pid = project.rsplit("/", 1)[1]
    credential = request(api + "/api/tokens", token, {"name": "Export fixture", "principal": "synthetic-reader",
                         "role": "read_only", "project_ids": [pid]})
    reader = credential["token"]
    selected_node = request(project + "/quickscan/" + job_id, reader)["selected_node_id"]
    assert job_id in {j["id"] for j in node_reports(project, reader, selected_node)}
    try:
        node_reports(api + "/api/projects/" + other_pid, reader, selected_node)
    except HTTPError as error:
        assert error.code == 403
    else:
        raise AssertionError("Read-only credential listed another project’s node reports")
    evidence_url = project + "/quickscan/" + job_id + "/owasp-evidence"
    original = request(evidence_url, reader)
    try:
        request(project + "/findings/" + finding["id"], token, {"status": "false_positive"}, method="PATCH")
        filtered = owasp_categories(request(evidence_url, reader))
        rule = filtered["A02"][finding["rule_id"]]
        assert not rule.get("exported_finding_ids") and rule["header_observations"]["signal"] == 1
    finally:
        request(project + "/findings/" + finding["id"], token, {"status": finding["status"]}, method="PATCH")
    assert request(evidence_url, reader) == original
    try:
        request(api + "/api/projects/" + other_pid + "/quickscan/" + job_id + "/owasp-evidence", reader)
    except HTTPError as error:
        assert error.code == 403
    else:
        raise AssertionError("Scoped read-only credential read another project's OWASP evidence")
    empty = request(project + "/quickscan/" + empty_job_id + "/reports/export", reader, {"format": "json"})
    assert json.loads(empty["content"])["findings"] == []
    try:
        request(api + "/api/projects/" + other_pid + "/quickscan/" + job_id + "/reports/export", reader, {"format": "json"})
    except HTTPError as error:
        assert error.code == 403
    else:
        raise AssertionError("Scoped read-only credential accessed another project")
    for extra in [{"collection_id": "unrelated"}, {"finding_ids": [finding["id"]]}]:
        try:
            request(project + "/quickscan/" + job_id + "/reports/export", token, {"format": "json", **extra})
        except HTTPError as error:
            assert error.code == 400
        else:
            raise AssertionError("A job export accepted conflicting selection criteria")
    path = work / "failed-job-export.json"
    for args in [("--project", other_pid, "report", "--job-id", job_id), ("report", "--job-id", "unknown-job")]:
        result = run(*args, "--out", str(path))
        assert result.returncode != 0 and "404" in result.stderr and not path.exists()
    result = run("report", "--job-id", job_id, "--collection-id", "other", "--out", str(path))
    assert result.returncode != 0 and not path.exists()
    print("CLI job exports matched the single new finding and the empty repeat audit across JSON, SARIF, CSV, and HTML. Unknown and wrong-project jobs wrote no files.")


async def verify_html_finding_link(evaluate, until, report, finding):
    markup = json.dumps(report.read_text())
    # A blob frame lets Chromium navigate the exact exported bytes as a standalone document.
    await evaluate(f"""(() => {{
        const frame = document.createElement('iframe');
        frame.id = 'fixture-html-report';
        frame.src = URL.createObjectURL(new Blob([{markup}], {{type: 'text/html'}}));
        document.body.append(frame);
    }})()""")
    frame = "document.querySelector('#fixture-html-report')"
    doc = frame + ".contentDocument"
    link = doc + ".querySelector('.owasp-evidence a[href^=\"#finding-\"]')"
    try:
        await until(f"!!{link}", "OWASP evidence link in downloaded report")
        assert finding["title"] in await evaluate(f"{link}.textContent")
        await evaluate(f"{link}.click()")
        await until(f"{doc}.querySelector(':target')?.dataset.findingId === {json.dumps(finding['id'])}",
                    "fragment opened the original finding card")
        assert finding["evidence"] in await evaluate(f"{doc}.querySelector(':target').innerText")
        assert await evaluate(f"{doc}.activeElement === {doc}.querySelector(':target')")
    finally:
        await evaluate(f"(() => {{ const frame = {frame}; URL.revokeObjectURL(frame.src); frame.remove(); }})()")


async def download_json(evaluate, until, job_id):
    # Read the blob passed to Chrome by the actual download action.
    await evaluate("""(() => {
        window.fixtureExport = null;
        const create = URL.createObjectURL;
        URL.createObjectURL = function(blob) {
            URL.createObjectURL = create;
            blob.text().then(text => window.fixtureExport = JSON.parse(text));
            return create.call(URL, blob);
        };
        [...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'JSON').click();
    })()""")
    await until(f"window.fixtureExport?.scan_job_id === {json.dumps(job_id)}", "download for selected scan")


async def check_exchange_findings(tab, project, token, target, hits, empty_project_id, cli, work):
    path = "/repeat-response"
    def capture():
        job = request(project + "/quickscan", token, {"target": target + path, "mode": "crawl",
                      "max_depth": 0, "max_pages": 1})
        url = project + "/quickscan/" + job["id"]
        wait_for(lambda: request(url, token)["status"] == "completed", "capture repeated URL")
        return request(url, token)["page_samples_by_depth"][0][0]

    first = capture()
    async with site_map(tab) as (evaluate, until):
        node = """document.querySelector('.tree-label[title$="/repeat-response"]')"""
        await reveal_tree_label(evaluate, until, node)
        await evaluate(f"{node}.closest('.tree-row').click()")
        response_tab = """[...document.querySelectorAll('.split-h .panel:last-child .tab-chip')].find(b => b.textContent.startsWith('Findings'))"""
        await until(f"Boolean({response_tab})", "Findings tab on the selected response")
        await evaluate(f"{response_tab}.click()")
        pane = "document.querySelector('.response-findings')"
        await until(f"{pane}?.innerText.includes('No stored findings')", "empty before audit")
        inspections = f"""{pane}?.querySelector('[aria-label="Passive checks for this response"]')"""
        await until(f"{inspections}?.innerText.includes('No passive check sample')", "crawl-only report has no passive samples")
        before = list(hits)
        job = request(project + "/sitemap/audit", token, {"node_id": target + path, "audit_level": "passive"})
        url = project + "/quickscan/" + job["id"]
        wait_for(lambda: request(url, token)["status"] == "completed", "passive response findings")
        await until(f"{pane}?.querySelector('code')?.textContent === 'passive.missing_x_content_type_options'", "live linked finding")
        async def check_samples(job_id, count):
            await until(f"{inspections}?.querySelector('h4')?.innerText.includes({json.dumps(job_id[:8])})",
                        "response inspections display the chosen report")
            rows = f"[...({inspections}?.querySelectorAll('li') ?? [])]"
            await until(f"{rows}.some(el => el.innerText.includes('passive.security_headers · Signals {count} · Findings created {count}'))",
                        "exact header check outcome")
            await until(f"{rows}.some(el => el.innerText.includes('passive.secrets_and_disclosures · Signals 0 · Findings created 0'))",
                        "second passive check ran without a signal")
        await check_samples(job["id"], 1)
        evidence = "document.querySelector('.scan-owasp-evidence')"
        async def verify_panel(finding_count):
            await until(f"{evidence} && !{evidence}.open", "closed evidence view for selected job")
            await evaluate(f"{evidence}.querySelector('summary').click()")
            await until(f"{evidence}.querySelectorAll('tbody tr').length === 10", "ten saved OWASP categories")
            rows = f"{evidence}.querySelector('[data-category=A02]')"
            rule = f"[...{rows}.querySelectorAll('li')].find(el => el.querySelector('code').textContent === 'passive.missing_x_content_type_options')"
            line = " ".join((await evaluate(f"{rule}.innerText")).split())
            label = "finding" if finding_count == 1 else "findings"
            assert f"{finding_count} {label} · 1 signal" in line, line
            empty = await evaluate(f"{evidence}.querySelector('[data-category=A05] td').innerText")
            assert empty == "No mapped evidence", empty
        await verify_panel(1)
        expected = [f for f in request(project + "/findings", token) if f["exchange_id"] == first["exchange_id"]]
        finding, = expected
        await evaluate(f"{pane}.querySelector('summary').click()")
        text = await evaluate(f"{pane}.innerText")
        for key in ("title", "severity", "status", "confidence", "description", "evidence", "remediation"):
            assert finding[key] in text, (key, text)
        duplicate = request(project + "/sitemap/audit", token, {"node_id": target + path, "audit_level": "passive"})
        await until(f"{inspections}?.querySelector('h4')?.innerText.includes({json.dumps(duplicate['id'][:8])})"
                    f" && {inspections}.innerText.includes('Duplicates suppressed 1')", "repeat audit retained duplicate evidence")
        await verify_panel(0)
        assert hits == before
        print("Site Map displayed all ten OWASP categories. A saved response produced one MIME-header finding, and its repeat audit retained the signal with zero new findings. Opening both views made zero target requests.")
        second = capture()
        before = list(hits)
        repeat = request(project + "/sitemap/audit", token, {"node_id": target + path, "audit_level": "passive"})
        repeat_url = project + "/quickscan/" + repeat["id"]
        wait_for(lambda: request(repeat_url, token)["status"] == "completed", "audit newer capture")
        result = request(repeat_url, token)
        row = next(row for row in result["passive_check_coverage"] if row["check_id"] == "passive.security_headers")
        sample, = row["recent_responses"]
        assert sample["exchange_id"] == second["exchange_id"] and sample["signals_detected"] == 0

        async def select_sample(sample):
            seq = sample["sequence_num"]
            row = f"[...document.querySelectorAll('tr')].find(row => row.cells[1]?.textContent.trim() === 'GET' && row.cells[0]?.textContent.trim().replace(/^#/, '') === '{seq}')"
            await until(f"Boolean({row})", f"saved exchange {seq} in the tree inspector")
            await evaluate(f"{row}.click()")
            await until(f"document.querySelector('.split-h')?.innerText.includes('Request #{seq}')", "selected saved response")
        await select_sample(second)
        await until(f"{pane}?.innerText.includes('No stored findings')", "second capture of the same URL is clean")
        await check_samples(repeat["id"], 0)
        await select_sample(first)
        await until(f"{pane}?.querySelectorAll('details').length === 1", "older response retains its finding")
        await until(f"{inspections}?.innerText.includes('No passive check sample')", "new audit did not inspect the older capture")
        selector = "document.querySelector('.toolbar.mono label select')"
        await evaluate(f"(() => {{ const el = {selector}; el.value = {json.dumps(job['id'])}; el.dispatchEvent(new Event('change')); }})()")
        await check_samples(job["id"], 1)
        await select_sample(second)
        await until(f"{inspections}?.innerText.includes('No passive check sample')", "older audit did not inspect the newer capture")
        projects = """document.querySelector('select[aria-label="Active Project"]')"""
        original = await evaluate(f"{projects}.value")
        for pid in (empty_project_id, original):
            await evaluate(f"(() => {{ const el = {projects}; el.value = {json.dumps(pid)}; "
                           "el.dispatchEvent(new Event('change')); })()")
            if pid == empty_project_id:
                await until("!document.querySelector('.tree-row') && !document.querySelector('.response-findings')",
                            "empty project clears the prior response and its findings")
            else:
                await reveal_tree_label(evaluate, until, node)
        assert hits == before

        async def open_report(report_id):
            selector = "document.querySelector('.toolbar.mono label select')"
            await until(f"[...({selector}?.options ?? [])].some(o => o.value === {json.dumps(report_id)})", "saved report choice")
            await evaluate(f"(() => {{ const s = {selector}; s.value = {json.dumps(report_id)}; s.dispatchEvent(new Event('change')); }})()")
            action = "[...document.querySelectorAll('button')].find(b => b.textContent.trim().startsWith('View Findings ('))"
            await until(f"!!{action}", "report Findings action")
            await evaluate(f"{action}.click()")
            await until(f"document.body.innerText.includes('Findings from report {report_id[:8]}')", "report-specific findings view")

        if cli:
            check_job_exports(cli, project, token, work, empty_project_id, job["id"], duplicate["id"], finding)
            await verify_html_finding_link(evaluate, until, work / f"report-{job['id']}.html", finding)
            assert 'href="#finding-' not in (work / f"report-{duplicate['id']}.html").read_text()
            assert hits == before
            print("Chromium followed the saved OWASP link to its focused evidence card. The repeat audit had no finding link. Neither report contacted the target.")

        await open_report(job["id"])
        assert len(request(project + "/findings", token)) > 1
        report_rows = "document.querySelectorAll('tr:has(td select)')"
        assert await evaluate(f"{report_rows}.length") == 1
        assert finding["rule_id"] in await evaluate(f"{report_rows}[0].innerText")
        await download_json(evaluate, until, job["id"])
        assert await evaluate("window.fixtureExport.findings.map(f => f.id)") == [finding["id"]]
        assert await evaluate("window.fixtureExport.scan_job_id") == job["id"]
        await evaluate("[...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'All project findings').click()")
        await until(f"{report_rows}.length > 1", "restored project finding list")
        await evaluate("document.querySelector('button[title*=\"Site Map\"]').click()")
        await open_report(duplicate["id"])
        assert await evaluate(f"{report_rows}.length") == 0
        assert await evaluate("document.body.innerText.includes('This report created no findings.')")
        await download_json(evaluate, until, duplicate["id"])
        assert await evaluate("window.fixtureExport.findings") == []
        assert await evaluate("window.fixtureExport.scan_coverage.activity") == "selected_audit"
        await evaluate("document.querySelector('button[title*=\"Site Map\"]').click()")
        selector = "document.querySelector('.toolbar.mono label select')"
        await until(f"!!{selector}", "Site Map restored")
        await evaluate(f"(() => {{ const s = {selector}; s.value = ''; s.dispatchEvent(new Event('change')); }})()")
        assert hits == before
    print("The first audit opened and exported only its new finding. The duplicate audit downloaded a report with zero findings and its own audit coverage. Returning to the project restored unrelated findings, with zero target requests.")
    print("The response inspector distinguished a zero-signal inspection from a missing sample, retained a suppressed duplicate and followed report selection across two captures.")
    print("Site Map displayed the exact finding, evidence and remediation for the older of two captures at one URL. The newer capture showed no findings, and switching between them sent no target requests.")

def check_passive_media(project, token, target, hits):
    # Each case uses the same bytes. Only the declared media type changes.
    cases = {
        "html": (True, True), "binary-with-parameter": (None, None),
        "vendor-json": (None, True), "text-json": (None, True), "script": (None, True),
        "lookalike": (None, None),
    }
    prefix = "/media-fixture/"
    for name in cases:
        baseline = request(project + "/quickscan", token, {"target": target + prefix + name, "mode": "crawl",
                           "max_depth": 0, "max_pages": 1})
        url = project + "/quickscan/" + baseline["id"]
        wait_for(lambda: request(url, token)["status"] != "running", "capture media fixture")
    before = list(hits)
    for name, (expected_csp, expected_nosniff) in cases.items():
        audit = request(project + "/sitemap/audit", token, {"node_id": target + prefix + name, "audit_level": "passive"})
        url = project + "/quickscan/" + audit["id"]
        wait_for(lambda: request(url, token)["status"] == "completed", "selected media audit")
        job = request(url, token)
        family = next(row for row in job["passive_check_coverage"] if row["check_id"] == "passive.security_headers")
        sample, = family["recent_responses"]
        checks = sample["page_header_checks"]
        assert (checks["missing_csp"], checks["missing_clickjacking_protection"], checks["missing_x_content_type_options"]) == (
            expected_csp, expected_csp, expected_nosniff), (name, checks)
        linked = {f["rule_id"] for f in request(project + "/findings", token) if f["exchange_id"] == sample["exchange_id"]}
        assert ("passive.set_cookie_shared_cache" in linked) == (name in {"html", "vendor-json", "text-json"}), (name, linked)
        assert ("passive.missing_csp" in linked) == bool(expected_csp), (name, linked)
        assert ("passive.missing_x_content_type_options" in linked) == bool(expected_nosniff), (name, linked)
        assert job["audit_requests_sent"] == 0
    assert before == hits
    print("Saved-response checks recognized HTML, vendor and text JSON, and JavaScript. Binary content with an HTML-like parameter and a JavaScript lookalike produced no page-header findings.")

async def check_csp_headers(tab, project, token, target, hits, reports):
    prefix = "/policy-fixture/"
    outcomes = ["empty", "protected", "mixed", "absent", "report-only", "both", "error", "json"]
    def findings():
        return [f for f in request(project + "/findings", token) if f["rule_id"] == "passive.empty_csp"]
    for case in outcomes:
        job = request(project + "/quickscan", token, {"target": target + prefix + case,
                      "mode": "crawl", "max_depth": 0, "max_pages": 1})
        url = project + "/quickscan/" + job["id"]
        wait_for(lambda: request(url, token)["status"] != "running", "capture CSP fixture")
    assert not findings()
    before = list(hits)
    audit = request(project + "/sitemap/audit", token, {"node_id": target + prefix.rstrip("/"), "audit_level": "passive"})
    url = project + "/quickscan/" + audit["id"]
    wait_for(lambda: request(url, token)["status"] != "running", "passive CSP branch audit")
    result = request(url, token)
    assert result["status"] == "completed" and result["passive_responses_submitted"] == len(outcomes)
    assert result["audit_requests_sent"] == 0 and hits == before
    samples = {}
    for case in outcomes:
        audit = request(project + "/sitemap/audit", token, {"node_id": target + prefix + case, "audit_level": "passive"})
        url = project + "/quickscan/" + audit["id"]
        wait_for(lambda: request(url, token)["status"] == "completed", "individual CSP negative control")
        job = request(url, token)
        family = next(check for check in job["passive_check_coverage"] if check["check_id"] == "passive.security_headers")
        sample, = family["recent_responses"]
        samples[case] = sample
        applicable = case in {"empty", "protected", "mixed", "both"}
        assert sample["enforced_csp_checks"] == {
            "empty_csp": (case == "empty") if applicable else None,
            "csp_allows_unsafe_inline_script": False if applicable else None,
        }, case
        if case in {"report-only", "both"}:
            assert sample["report_only_csp_present"] is True
            assert sample["page_header_checks"]["missing_csp"] == (case == "report-only")
            async with site_map(tab) as (evaluate, until):
                selector = "document.querySelector('.toolbar .pill.ok')?.parentElement.querySelector('select')"
                await until(f"{selector}?.options[1]?.value === {json.dumps(job['id'])}", "selected CSP audit")
                await evaluate("document.querySelector('.passive-evidence').open = true")
                await evaluate("document.querySelector('.page-header-checks').open = true")
                text = await evaluate("document.querySelector('.page-header-checks').innerText")
                expected = "Report-only header only" if case == "report-only" else "Enforced and report-only headers present"
                assert expected in text, text

    assert hits == before
    assert samples["absent"]["report_only_csp_present"] is False
    assert samples["absent"]["page_header_checks"]["missing_csp"] is True
    rows = {f["exchange_id"]: f for f in request(project + "/findings", token) if f["rule_id"] == "passive.missing_csp"}
    report_only = rows[samples["report-only"]["exchange_id"]]
    assert report_only["title"] == "Report-only CSP header without an enforced CSP header"
    assert "/policy-reports" not in report_only["evidence"]
    assert rows[samples["absent"]["exchange_id"]]["title"] == "Missing Content-Security-Policy header"
    assert samples["both"]["exchange_id"] not in rows
    finding, = findings()
    source = request(project + "/exchanges/" + finding["exchange_id"], token)["summary"]
    assert source["path"] == prefix + "empty"
    async with site_map(tab) as (evaluate, until):
        for case in ["empty", "protected", "mixed", "report-only", "both"]:
            await evaluate(f"""(() => {{
              const frame = document.createElement('iframe');
              frame.id = 'csp-control';
              frame.onload = () => frame.dataset.loaded = 'yes';
              frame.src = {json.dumps(target + prefix + case)};
              document.body.appendChild(frame);
            }})()""")
            await until("document.getElementById('csp-control')?.dataset.loaded === 'yes'", "CSP frame load")
            assert ("/policy-image/" + case + ".svg" in hits) == (case in {"empty", "report-only"}), case
            await evaluate("document.getElementById('csp-control').remove()")
    wait_for(lambda: (prefix + "report-only", "report", "img-src") in reports, "Chromium report-only image violation")
    print("Chromium fetched the image under the report-only policy and reported the violation to the loopback receiver. With both headers present, the enforced policy blocked the image.")
    print("Passive branch audit linked the empty enforced CSP to its saved HTML response. Chromium loaded the image with the empty policy and blocked it with either restrictive header control.")

# The last field is whether a second HTTP origin can embed the document.
INLINE_POLICIES = {
    "joined": (["script-src 'unsafe-inline', script-src-elem 'unsafe-inline'"], True),
    "separate": (["script-src 'unsafe-inline'", "img-src 'self'"], True),
    "neutral-first": (["img-src 'self', script-src 'unsafe-inline'"], True),
    "restrictive": (["script-src 'unsafe-inline', default-src 'self'"], False),
    "sandbox": (["script-src 'unsafe-inline'; sandbox"], False),
    "sandbox-allows": (["sandbox allow-scripts, script-src 'unsafe-inline'"], True),
    "sandbox-intersection": (["sandbox allow-scripts; script-src 'unsafe-inline'", "sandbox"], False),
    "directive-order": (["script-src-elem 'self'; script-src 'unsafe-inline'; script-src-elem 'unsafe-inline'"], False),
    "nonce": (["script-src 'unsafe-inline' 'nonce-Zml4dHVyZQ=='"], False),
}


async def check_inline_policies(tab, project, token, target, hits):
    prefix = "/inline-policy/"
    exchanges = {}
    async def navigate(page):
        # Sandboxed pages may disable the script timers used by the workbench fixture.
        async with websockets.connect(tab["webSocketDebuggerUrl"]) as socket:
            await socket.send(json.dumps({"id": 1, "method": "Page.navigate", "params": {"url": page}}))
            while True:
                message = json.loads(await asyncio.wait_for(socket.recv(), timeout=5))
                if message.get("id") == 1:
                    assert "error" not in message and "errorText" not in message["result"], message
                    return

    async with site_map(tab) as (evaluate, until):
        workbench = await evaluate("location.href")
        for case, (_, allowed) in INLINE_POLICIES.items():
            page = target + prefix + case
            await navigate(page)
            await until(f"location.href === {json.dumps(page)} && document.readyState === 'complete'", case)
            assert await evaluate("document.title === 'Script ran'") == allowed, case
            job = request(project + "/quickscan", token, {"target": page, "mode": "crawl", "max_pages": 1, "max_depth": 0})
            url = project + "/quickscan/" + job["id"]
            wait_for(lambda: request(url, token)["status"] == "completed", "stored inline policy")
            exchanges[case] = request(url, token)["page_samples_by_depth"][0][0]["exchange_id"]
        await navigate(workbench)
        await until("!!document.querySelector('button[title*=\"Site Map\"]')", "restored workbench")
    before = list(hits)
    reviewed = {}
    for case in INLINE_POLICIES:
        job = request(project + "/sitemap/audit", token, {"node_id": target + prefix + case, "audit_level": "passive"})
        url = project + "/quickscan/" + job["id"]
        wait_for(lambda: request(url, token)["status"] == "completed", "passive inline policy audit")
        result = request(url, token)
        assert result["passive_responses_submitted"] == 1 and result["audit_requests_sent"] == 0
        family = next(row for row in result["passive_check_coverage"] if row["check_id"] == "passive.security_headers")
        sample, = family["recent_responses"]
        allowed = INLINE_POLICIES[case][1]
        assert sample["exchange_id"] == exchanges[case]
        assert sample["enforced_csp_checks"] == {"empty_csp": False, "csp_allows_unsafe_inline_script": allowed}
        if case in {"joined", "sandbox"}:
            reviewed[result["id"]] = result
            async with site_map(tab) as (evaluate, until):
                selector = "document.querySelector('.toolbar.mono label select')"
                await until(f"{selector}?.options[1]?.value === {json.dumps(job['id'])}", "current CSP report")
                await evaluate("document.querySelector('.passive-evidence').open = true")
                await evaluate("[...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'Expand All').click()")
                node = f"""document.querySelector('.tree-label[title$="{prefix}{case}"]')"""
                await reveal_tree_label(evaluate, until, node)
                await evaluate(f"{node}.closest('.tree-row').click()")
                response_tab = "[...document.querySelectorAll('.split-h .panel:last-child .tab-chip')].find(b => b.textContent.startsWith('Findings'))"
                await until(f"!!{response_tab}", "response Findings tab")
                await evaluate(f"{response_tab}.click()")
                for container in (".passive-evidence", ".response-findings"):
                    panel = f"document.querySelector('{container} .enforced-csp-evidence')"
                    await until(f"!!{panel}", "CSP response evidence")
                    await evaluate(f"{panel}.open = true")
                    expected = "Signal detected" if allowed else "No signal"
                    await until(f"{panel}?.innerText.includes('Explicit allowance for arbitrary inline scripts · {expected}')",
                                "inline policy outcome for the selected capture")
                    assert "Empty enforced policy · No signal" in await evaluate(f"{panel}.innerText")
    rows = request(project + "/findings", token)
    flagged = {f["exchange_id"] for f in rows if f["rule_id"] == "passive.csp_allows_unsafe_inline_script"}
    mismatches = [case for case, (_, allowed) in INLINE_POLICIES.items() if (exchanges[case] in flagged) != allowed]
    assert hits == before and not mismatches, (hits[len(before):], mismatches)
    print(f"Passive inline-script CSP findings matched Chromium on {len(INLINE_POLICIES)} saved pages, including joined policies and blocking sandboxes. Endpoint audits sent zero target requests.")
    return reviewed


FRAME_POLICIES = {
    "wildcard-deny": (["frame-ancestors *"], ["DENY"], False, True),
    "wildcard-sameorigin": (["frame-ancestors 'self' *"], ["SAMEORIGIN"], False, True),
    "first-wildcard": (["frame-ancestors *; frame-ancestors 'self'"], ["DENY"], False, True),
    "first-self": (["frame-ancestors 'self'; frame-ancestors *"], ["DENY"], False, False),
    "second-header": (["frame-ancestors *", "frame-ancestors 'self'"], [], False, False),
    "policy-list": (["frame-ancestors *, frame-ancestors 'none'"], [], False, False),
    "empty": (["frame-ancestors"], [], False, False),
    "unsupported": (["frame-ancestors 'unsafe-inline'"], [], False, False),
    "report-only": (["frame-ancestors *"], ["DENY"], True, False),
    "fallback": (["default-src 'self'"], ["DENY"], False, False),
    "unprotected": ([], [], False, True),
    "repeated-deny": ([], ["DENY", "deny"], False, False),
    "combined-sameorigin": ([], ["SAMEORIGIN, sameorigin"], False, False),
    "conflicting": ([], ["DENY", "SAMEORIGIN"], False, False),
    "deny-and-unknown": ([], ["unknown, DENY"], False, False),
    "allowall-and-unknown": ([], ["ALLOWALL", "unknown"], False, False),
    "allowall-only": ([], ["ALLOWALL", "allowall"], False, True),
    "unknown-only": ([], ["unknown", "other"], False, True),
    "quoted-comma": ([], ['"invalid, DENY, value"'], False, True),
    "precedence-over-conflict": (["frame-ancestors *"], ["DENY", "SAMEORIGIN"], False, True),
}


async def check_frame_policies(tab, project, token, target, hits):
    prefix = "/frame-policy/"
    exchanges = {}
    async with site_map(tab) as (evaluate, until):
        assert await evaluate("location.origin") != target
        for case, (_, _, _, allowed) in FRAME_POLICIES.items():
            url = target + prefix + case
            await evaluate(f"""(() => {{
                const frame = document.createElement('iframe');
                frame.id = 'frame-policy-control';
                frame.onload = () => frame.dataset.loaded = 'yes';
                frame.src = {json.dumps(url)};
                document.body.appendChild(frame);
            }})()""")
            await until("document.getElementById('frame-policy-control')?.dataset.loaded === 'yes'", case)
            assert ("/policy-image/frame-" + case + ".svg" in hits) == allowed, case
            await evaluate("document.getElementById('frame-policy-control').remove()")
            job = request(project + "/quickscan", token, {"target": url, "mode": "crawl", "max_depth": 0, "max_pages": 1})
            job_url = project + "/quickscan/" + job["id"]
            wait_for(lambda: request(job_url, token)["status"] == "completed", case)
            exchanges[case] = request(job_url, token)["page_samples_by_depth"][0][0]["exchange_id"]
    print(f"Chromium verified cross-origin framing for all {len(FRAME_POLICIES)} local policy combinations.")
    before = list(hits)
    audit = request(project + "/sitemap/audit", token, {"node_id": target + prefix[:-1], "audit_level": "passive"})
    job_url = project + "/quickscan/" + audit["id"]
    wait_for(lambda: request(job_url, token)["status"] == "completed", "frame-policy audit")
    result = request(job_url, token)
    assert result["audit_requests_sent"] == 0 and hits == before
    assert result["passive_responses_submitted"] == len(exchanges)
    family = next(row for row in result["passive_check_coverage"] if row["check_id"] == "passive.security_headers")
    checks = {sample["exchange_id"]: sample["page_header_checks"]["missing_clickjacking_protection"]
              for sample in family["recent_responses"]}
    # Branch audits consolidate this rule per origin. Audit the affected saved
    # endpoints independently to verify the evidence attached to each finding.
    for case, (_, _, _, allowed) in FRAME_POLICIES.items():
        if allowed:
            audit = request(project + "/sitemap/audit", token, {"node_id": target + prefix + case, "audit_level": "passive"})
            job_url = project + "/quickscan/" + audit["id"]
            wait_for(lambda: request(job_url, token)["status"] == "completed", "framing endpoint audit")
    assert hits == before
    findings = {f["exchange_id"]: f for f in request(project + "/findings", token)
                if f["rule_id"] == "passive.missing_clickjacking_protection"}
    for case, exchange in exchanges.items():
        allowed = FRAME_POLICIES[case][-1]
        assert checks[exchange] == allowed, (case, checks[exchange], allowed)
        assert (exchange in findings) == allowed, case
        if allowed and FRAME_POLICIES[case][0]:
            assert "wildcard" in findings[exchange]["description"] and "'none'" in findings[exchange]["remediation"]
    print("The saved-response audit agreed with Chromium for every framing control and made zero target requests.")


async def check_passive_body_decoding(tab, project, token, serve, cli, work):
    hits = []
    html = b'<html><input type="password"></html>'

    wrapped = zlib.compress(html)
    raw_encoder = zlib.compressobj(wbits=-15)
    bare = raw_encoder.compress(html) + raw_encoder.flush()
    controls = {
        "valid": ("gzip", gzip.compress(html), "complete"),
        "invalid": ("gzip", html, "decode_failed"),
        "unsupported": ("br", html, "unsupported_encoding"),
        "wrapped": ("deflate", wrapped, "complete"),
        "bare": ("deflate", bare, "complete"),
        "bad-checksum": ("deflate", wrapped[:-1] + bytes([wrapped[-1] ^ 1]), "decode_failed"),
    }

    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            control = controls.get(self.path.rsplit("/", 1)[-1])
            if control is None:
                self.send_error(404)
                return
            coding, body, _ = control
            self.send_response(200)
            self.send_header("Content-Encoding", coding)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    target = serve(Target)
    reports = {}
    captures = {}
    async with site_map(tab) as (evaluate, until):
        for case, (_, wire_body, expected) in controls.items():
            complete = expected == "complete"
            url = target + "/coding/" + case
            await evaluate("window.decodingControl=null; fetch(" + json.dumps(url) + ")"
                           ".then(r=>r.text()).then(text=>window.decodingControl=text.includes('password'),()=>window.decodingControl=false)")
            await until("window.decodingControl !== null", "Chromium body decoding")
            assert await evaluate("window.decodingControl") == complete
            crawl = request(project + "/quickscan", token, {"target": url, "mode": "crawl", "max_depth": 0, "max_pages": 1})
            route = project + "/quickscan/"
            wait_for(lambda: request(route + crawl["id"], token)["status"] != "running", "encoded capture")
            saved = request(route + crawl["id"], token)
            captures[case] = saved
            exchange = saved["page_samples_by_depth"][0][0]["exchange_id"]
            exchange_url = project + "/exchanges/" + exchange
            stored = request(exchange_url, token)["resp_raw_base64"]
            assert base64.b64decode(stored).partition(b"\r\n\r\n")[2] == wire_body
            inspected = request(project.split("/api/projects/")[0] + "/api/inspector/parse", token, {"raw_base64": stored})
            assert inspected["decoded_body_failed"] == (not complete)
            assert inspected["renderable_html"] == complete
            if complete:
                assert inspected["decoded_body_text"].encode() == html
                assert base64.b64decode(inspected["decoded_body_base64"]) == html
            else:
                assert inspected["decoded_body_error"] and inspected["decoded_body_pretty"] is None
            before = hits.copy()
            audit = request(project + "/sitemap/audit", token, {"node_id": url, "audit_level": "passive"})
            wait_for(lambda: request(route + audit["id"], token)["status"] != "running", "encoded response audit")
            report = request(route + audit["id"], token)
            reports[case] = report
            assert report["status"] == ("completed" if complete else "incomplete"), report["error_text"]
            for family in report["passive_check_coverage"]:
                assert family["bodies_incomplete"] == int(not complete)
                assert family["recent_responses"][0]["body_inspection"] == expected
            rules = {r["rule_id"] for r in request(project + "/findings", token) if r["exchange_id"] == exchange}
            assert ("passive.cleartext_password_form" in rules) == complete
            assert "passive.missing_csp" in rules
            if cli and case == "invalid":
                args = [str(cli), "--api-url", project.split("/api/projects/")[0], "--token", token, "scan-report", audit["id"]]
                output = subprocess.check_output(args, cwd=work, text=True, timeout=10,
                    env={"HOME": str(work), "SPIDERTRON_NO_AUTO_UPDATE": "1"})
                assert "bodies_incomplete=1" in output and "body skipped because decoding failed" in output
            assert request(exchange_url, token)["resp_raw_base64"] == stored
            assert hits == before
        before = hits.copy()
        report_id = json.dumps(reports["invalid"]["id"])
        select = "document.querySelector('.toolbar .pill.err')?.parentElement.querySelector('select')"
        await until(f"[...({select}?.options ?? [])].some(o => o.value === {report_id})", "saved body report")
        await evaluate(f"(() => {{const s={select};s.value={report_id};s.dispatchEvent(new Event('change'))}})()")
        await until("document.querySelector('.passive-evidence')?.textContent.includes('Body skipped because decoding failed')",
                    "saved passive body outcome")
        assert hits == before
        audit = request(project + "/sitemap/audit", token, {"node_id": target + "/coding", "audit_level": "passive"})
        route = project + "/quickscan/" + audit["id"]
        wait_for(lambda: request(route, token)["status"] != "running", "saved coding branch")
        report = request(route, token)
        assert report["status"] == "incomplete" and report["passive_responses_submitted"] == 6
        expected = [{"check_id": family, "responses_inspected": 6, "bodies_incomplete": 3,
                     "reasons": {"decode_failed": 2, "prefix_only": 0, "unsupported_encoding": 1},
                     "reason_unavailable": 0} for family in ("passive.security_headers", "passive.secrets_and_disclosures")]
        for fmt in ("json", "sarif", "html", "csv"):
            export = request(route + "/reports/export", token, {"format": fmt, "redact": True})
            coverage = export["scan_coverage"]
            assert coverage["passive_body_coverage"] == expected
            assert coverage["passive_responses_submitted"] == 6 and coverage["audit_requests_sent"] == 0
            if fmt == "html":
                rows = await evaluate("(() => {const page = new DOMParser().parseFromString("
                    + json.dumps(export["content"]) + ", 'text/html');"
                    + "const t = [...page.querySelectorAll('table')].find(t => t.caption?.textContent === "
                    + "'Response body inspection by passive check');"
                    + "return [...t.tBodies[0].rows].map(row => [...row.cells].map(cell => cell.textContent))})()")
                assert rows == [[row["check_id"], "6", "3", "0", "2", "1", "0"] for row in expected]
            elif fmt == "json":
                assert json.loads(export["content"])["scan_coverage"] == coverage
            elif fmt == "sarif":
                assert json.loads(export["content"])["runs"][0]["properties"]["scan_coverage"] == coverage
            else:
                assert len(list(csv.DictReader(io.StringIO(export["content"])))) == export["findings_count"]
        assert hits == before
        for case in ("wrapped", "bad-checksum"):
            saved = captures[case]
            job_id = json.dumps(saved["id"])
            select = "document.querySelector('.toolbar.mono label select')"
            await until(f"[...({select}?.options ?? [])].some(o=>o.value === {job_id})", "encoded crawl report")
            await evaluate(f"(() => {{const s={select};s.value={job_id};s.dispatchEvent(new Event('change'))}})()")
            seq = saved["page_samples_by_depth"][0][0]["sequence_num"]
            button = f"document.querySelector('button[aria-label=\"Open request #{seq} at depth 0 in History\"]')"
            await until(f"!!{button}", "encoded capture link")
            await evaluate(f"{button}.click()")
            panel = "document.querySelector('button[title^=\"Send response to Comparer Left\"]')?.closest('.panel')"
            def tab_button(label):
                return f"[...({panel}?.querySelectorAll('button') ?? [])].find(b => b.textContent.trim() === {json.dumps(label)})"
            await until(f"!!{tab_button('Inspector')}", "response inspector")
            await evaluate(f"{tab_button('Inspector')}.click()")
            await until(f"!!{tab_button('Decoded / Pretty')}", "decoded view")
            await evaluate(f"{tab_button('Decoded / Pretty')}.click()")
            if case == "wrapped":
                await until(f"{panel}?.querySelector('pre')?.textContent === {json.dumps(html.decode())}", "original decoded markup")
                assert await evaluate(f"!!{tab_button('Sandboxed Render')}")
                assert await evaluate(f"{panel}.innerText.includes('HTML decoded as UTF-8')")
            else:
                await until(f"{panel}?.innerText.includes('Showing fallback bytes')", "failed deflate message")
                assert not await evaluate(f"!!{tab_button('Sandboxed Render')}")
            await evaluate("document.querySelector('button[title*=\"Site Map\"]').click()")
        assert hits == before
    print("History displayed the original HTML for wrapped deflate. Corrupt deflate displayed a failure and fallback bytes. Neither inspection contacted the target.")
    print("All four branch exports preserved six submitted responses and three incomplete bodies per check. JSON, SARIF and HTML carried the reason breakdown without another target request.")
    print("Chromium and the passive audit decoded gzip and both deflate variants. All six saved responses retained their wire bytes and header findings, with zero additional audit requests.")


def check_throttled_browser_cancel(projects, token, serve):
    hits = []

    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            body = b'<img src="/queued.png">' if self.path == "/entry" else b"image"
            self.send_response(200)
            self.send_header("Content-Type", "text/html" if self.path == "/entry" else "image/png")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    target = serve(Target)
    pid = request(projects, token, {"name": "Browser cancellation", "activate": False})["id"]
    project = f"{projects}/{pid}"
    # Exercise each pacing mechanism independently. A pool reservation lets the
    # test observe when Chromium's second request is actually waiting.
    for source in ("job", "pool"):
        hits.clear()
        pool = {"id": source}
        options = {"requests_per_second": 0.1} if source == "job" else {}
        if source == "pool":
            pool["max_requests_per_second"] = 0.1
        request(project + "/pools", token, [pool], method="PUT")

        def stats():
            return next(row for row in request(project + "/pools/stats", token) if row["pool_id"] == source)

        job = request(project + "/quickscan", token, {"target": target + "/entry", "mode": "crawl",
                      "engine": "browser", "max_depth": 1, "pool_id": source, **options})
        report = project + "/quickscan/" + job["id"]

        def waiting():
            state = stats()
            return state["requests_dispatched"] >= 2 and state["current_in_flight"] > 0

        wait_for(waiting, f"browser image waiting for {source} rate limit")
        assert hits == ["/entry"], hits
        request(report + "/cancel", token, {})
        wait_for(lambda: request(report, token)["status"] == "cancelled",
                 f"cancelled browser job during {source} pacing", timeout=3)
        assert stats()["current_in_flight"] == 0 and hits == ["/entry"], (stats(), hits)

    print("Browser cancellation interrupted both the job and pool ten-second rate waits. Each target saw only the entry request and each pool released its reservation.")


def check_wide_crawl_pages(tab, project, token, serve, other_project, database, cli=None):
    hits = []
    reveal_chain = False
    class WideSite(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            path = urlsplit(self.path).path
            status = 200
            if path in ("/wide-static", "/wide-browser"):
                count = 55 if path.endswith("static") else 10
                body = "".join(f'<a href="{path}/page-{i}?item={i}">Page {i}</a>' for i in range(count)).encode()
            elif reveal_chain and path == "/wide-static/page-0":
                body = b'<a href="/wide-static/new">New page</a>'
            elif path == "/wide-static/new":
                body = b'<a href="/wide-static/deeper">Second link</a>'
            elif path.startswith(("/wide-static/page-", "/wide-browser/page-")) or path in ("/index-write-failure", "/wide-static/deeper"):
                body = b"Captured navigation page"
            else:
                status, body = 404, b"Missing"
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args):
            pass

    target = serve(WideSite)
    def crawl(path, engine, count):
        start = request(project + "/quickscan", token, {"target": target + path, "engine": engine, "mode": "crawl",
            "requests_per_second": 50, "max_depth": 1, "max_pages": 100})
        url = project + "/quickscan/" + start["id"]
        wait_for(lambda: request(url, token)["status"] != "running", "wide crawl", timeout=90)
        job = request(url, token)
        assert job["status"] == "completed" and job["pages_by_depth"] == count, job
        return url, job

    async def open_late_page(job, second):
        async with site_map(tab) as (evaluate, until):
            selector = "document.querySelector('.toolbar.mono label select')"
            await until(f"[...({selector}?.options ?? [])].some(o=>o.value === {json.dumps(job['id'])})", "wide crawl report")
            await evaluate(f"(() => {{const el={selector};el.value={json.dumps(job['id'])};el.dispatchEvent(new Event('change'));}})()")
            await evaluate("document.querySelector('.crawl-depth-report').open = true")
            def depth_panel(depth):
                return f"document.querySelector('details[aria-label=\"Saved requests at depth {depth}\"]')"
            root_panel = depth_panel(0)
            await until(f"!!{root_panel}", "single captured starting page")
            await evaluate(f"{root_panel}.querySelector('summary').click()")
            await until(f"{root_panel}.querySelectorAll('li').length === 1", "single saved request")
            root_text = await evaluate(f"{root_panel}.querySelector('li').textContent")
            assert "200 · GET " + target + "/wide-static" in root_text
            assert await evaluate(f"{root_panel}.querySelector('summary').textContent.trim()") == "Browse 1 saved request"
            panel = depth_panel(1)
            await until(f"!!{panel}", "depth request list")
            await evaluate(f"{panel}.querySelector('summary').click()")
            await until(f"{panel}.querySelectorAll('li').length === 50", "first fifty requests")
            def nav(name):
                return f"[...{panel}.querySelectorAll('button')].find(b=>b.textContent.trim()==='{name}')"
            await evaluate(f"{nav('Next')}.click()")
            await until(f"{panel}.querySelectorAll('li').length === 5", "last five requests")
            await evaluate(f"{nav('Previous')}.click()")
            await until(f"{panel}.querySelectorAll('li').length === 50", "return to first page")
            await evaluate(f"{nav('Next')}.click()")
            last = second[-1]
            button = f"{panel}.querySelector('button[aria-label=\"Open request #{last['sequence_num']} in History\"]')"
            await until(f"!!{button}", "last saved exchange")
            await evaluate(f"{button}.click()")
            needle = f"GET {last['path']}?{last['query']} HTTP/1.1"
            await until(f"[...document.querySelectorAll('.code-view')].some(el=>el.textContent.includes({json.dumps(needle)}))",
                        "original request beyond the inline samples")
            await evaluate("document.querySelector('button[title*=\"Site Map\"]').click()")

    for engine, count in (("static", 55), ("browser", 10)):
        url, job = crawl("/wide-" + engine, engine, [1, count])
        assert job["indexed_pages_by_depth"] == [1, count] and len(job["page_samples_by_depth"][1]) == 8
        before = list(hits)
        size = 50 if engine == "static" else 5
        first = request(url + f"/pages/1?limit={size}", token)
        second = request(url + f"/pages/1?limit={size}&after={first['next_after']}", token)
        if cli:
            def run(*args, check=True):
                return subprocess.run([str(cli), "--api-url", project.split("/api/projects/")[0], "--token", token, *args],
                    capture_output=True, text=True, timeout=10, check=check,
                    env={"HOME": str(database.parent), "SPIDERTRON_NO_AUTO_UPDATE": "1"})
            command = ["scan-report", job["id"], "--depth", "1", "--limit", str(size)]
            following = [*command, "--after", str(first["next_after"])]
            assert json.loads(run("--json", *command).stdout) == first
            assert json.loads(run("--json", *following).stdout) == second
            assert f"Next page with --after {first['next_after']}" in run(*command).stdout
            text = run(*following).stdout
            assert "Next page" not in text and f"{count} captured" in text
            for row in second["pages"]:
                assert f"#{row['sequence_num']} [200] GET {target}{row['path']}?{row['query']} · exchange {row['exchange_id']}" in text
            if engine == "static":
                for invalid in [("scan-report", "--depth", "1"), ("scan-report", job["id"], "--after", "2"),
                                ("scan-report", job["id"], "--depth", "1", "--limit", "0")]:
                    assert run(*invalid, check=False).returncode != 0
                wrong = run("--project", other_project.rsplit("/", 1)[1], *command, check=False)
                assert wrong.returncode != 0 and "404" in wrong.stderr
            print(f"CLI matched both {engine} depth pages and printed the exact saved URLs and exchange IDs.")
        pages = first["pages"] + second["pages"]
        assert len(pages) == len({p["exchange_id"] for p in pages}) == count
        assert [p["sequence_num"] for p in pages] == sorted(p["sequence_num"] for p in pages)
        assert first["captured"] == count and second["next_after"] is None
        assert {p["path"] for p in pages} == {f"/wide-{engine}/page-{i}" for i in range(count)}
        assert all(p["status_code"] == 200 and p["method"] == "GET" and p["host"] == "127.0.0.1" for p in pages)
        if engine == "static":
            asyncio.run(open_late_page(job, second["pages"]))
            restore = (job["id"], pages[-1])
            for bad, status in [(url + "/pages/1?limit=0", 400), (url + "/pages/100", 404),
                    (other_project + "/quickscan/" + job["id"] + "/pages/1", 404)]:
                try:
                    request(bad, token)
                except HTTPError as exc:
                    assert exc.code == status
                else:
                    raise AssertionError("Invalid depth lookup was accepted")
        assert hits == before
        print(f"{engine} crawl indexed all {count} depth-one pages. Paging their saved requests sent zero target requests.")

    for reveal_chain, expected in ((False, [56]), (True, [56, 1, 1])):
        start = request(project + "/sitemap/crawl", token, {"node_id": target + "/wide-static", "mode": "crawl",
                        "engine": "static", "requests_per_second": 50, "max_depth": 2, "max_pages": 100})
        url = project + "/quickscan/" + start["id"]
        wait_for(lambda: request(url, token)["status"] != "running", "crawl previously recorded branch")
        saved = request(url, token)
        assert saved["branch_start_url_count"] == 56 and saved["pages_by_depth"] == expected, saved
        assert saved["status"] == "completed"
    print("The branch supplied 56 starting URLs in both runs. Recrawling its recorded pages reported depth zero. Two new links then reached depths one and two.")

    with sqlite3.connect(database) as db:
        db.execute("""CREATE TRIGGER fixture_reject_crawl_index BEFORE INSERT ON crawl_page_captures
            WHEN EXISTS (SELECT 1 FROM exchanges WHERE project_id=NEW.project_id AND sequence_num=NEW.sequence_num
            AND path='/index-write-failure') BEGIN SELECT RAISE(FAIL,'fixture cannot index'); END""")
    try:
        url, job = crawl("/index-write-failure", "static", [1])
        assert job["indexed_pages_by_depth"] == [0] and len(job["page_samples_by_depth"][0]) == 1
        assert request(url + "/pages/0", token) == {"captured": 1, "pages": [], "next_after": None}
    finally:
        with sqlite3.connect(database) as db:
            db.execute("DROP TRIGGER fixture_reject_crawl_index")
    return restore


def check_disclosure_byte_offsets(project, token, serve):
    markers = {
        "passive.leaked_private_key": b"-----BEGIN PRIVATE KEY-----",
        "passive.leaked_aws_key": b"AKIAABCDEFGHIJKLMNOP",
        "passive.leaked_secret_token": b"api_key=TESTSECRETKEY1234567890",
    }
    controls = {"text": b"abc ", "binary": bytes([255, 128, 88, 32]), "clean": b"abc "}
    hits = []
    class Site(BaseHTTPRequestHandler):
        def do_GET(self):
            case = self.path.rsplit("/", 1)[-1]
            if case not in controls:
                self.send_error(404)
                return
            hits.append(self.path)
            data = controls[case] + (b"no matching markers" if case == "clean" else b"\n".join(markers.values()))
            body = gzip.compress(data)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args):
            pass
    origin = serve(Site) + "/offset"
    for case in controls:
        target = origin + "/" + case
        crawl = request(project + "/quickscan", token, {"target": target, "mode": "crawl", "max_pages": 1, "max_depth": 0})
        route = project + "/quickscan/" + crawl["id"]
        wait_for(lambda: request(route, token)["status"] == "completed", "capture byte offsets")
        exchange = request(route, token)["page_samples_by_depth"][0][0]["exchange_id"]
        before = list(hits)
        link = project + "/exchanges/" + exchange
        wire = request(link, token)["resp_raw_base64"]
        entity = gzip.decompress(base64.b64decode(wire).partition(b"\r\n\r\n")[2])
        audit = request(project + "/sitemap/audit", token, {"node_id": target, "audit_level": "passive"})
        job_url = project + "/quickscan/" + audit["id"]
        wait_for(lambda: request(job_url, token)["status"] == "completed", "saved offset audit")
        found = {r["rule_id"]: r for r in request(project + "/findings", token)
                 if r["exchange_id"] == exchange and r["rule_id"] in markers}
        assert set(found) == (set() if case == "clean" else set(markers))
        for rule, finding in found.items():
            assert f"byte offset {entity.index(markers[rule])};" in finding["evidence"]
            assert markers[rule].decode() not in finding["evidence"]
        assert request(job_url, token)["audit_requests_sent"] == 0
        assert wire == request(link, token)["resp_raw_base64"] and hits == before
    print("All three disclosure rules linked exact byte offsets in text and non-UTF-8 gzip bodies. The clean control produced no marker findings. Auditing and reading evidence sent zero target requests.")


def check_saved_html_charsets(project, token, serve, chrome, work):
    markup = '<!doctype html><title>Café</title><input type="password">'
    le = markup.encode("utf-16-le")
    be = markup.encode("utf-16-be")
    controls = {
        "utf8": (markup.encode(), "utf-8", "UTF-8", True),
        "little": (le, '"Utf-16LE"', "UTF-16LE", True),
        "big": (be, "UTF-16BE", "UTF-16BE", True),
        "bom-wins": (b"\xfe\xff" + be, "utf-8", "UTF-16BE", True),
        "utf8-bom-wins": (b"\xef\xbb\xbf" + markup.encode(), "UTF-16LE", "UTF-8", True),
        "latin": (markup.encode("cp1252"), "ISO-8859-1", "windows-1252", True),
        "wrong-label": (be, "utf-8", "UTF-8", False),
        "text-control": (markup.replace("password", "text").encode("utf-16-le"), "UTF-16LE", "UTF-16LE", False),
    }
    hits = []
    class Site(BaseHTTPRequestHandler):
        def do_GET(self):
            case = self.path.rsplit("/", 1)[-1]
            if case not in controls:
                self.send_error(404)
                return
            hits.append(self.path)
            body, label, _, _ = controls[case]
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=" + label)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args):
            pass
    origin = serve(Site)
    parent = origin + "/charset"
    captured = {}
    for case, (body, _, encoding, expected) in controls.items():
        url = parent + "/" + case
        dom = subprocess.check_output([chrome, "--headless=new", "--no-sandbox", "--disable-background-networking",
            "--disable-dev-shm-usage", "--user-data-dir=" + str(work / "charset-oracle"), "--dump-dom", url],
            text=True, stderr=subprocess.DEVNULL, timeout=20)
        assert ('<input type="password">' in dom) == expected, case
        job = request(project + "/quickscan", token, {"target": url, "mode": "crawl", "max_depth": 0, "max_pages": 1})
        route = project + "/quickscan/" + job["id"]
        wait_for(lambda: request(route, token)["status"] == "completed", "charset capture")
        exchange = request(route, token)["page_samples_by_depth"][0][0]["exchange_id"]
        captured[case] = exchange
        raw = request(project + "/exchanges/" + exchange, token)["resp_raw_base64"]
        before = list(hits)
        parsed = request(project.split("/api/projects/")[0] + "/api/inspector/parse", token, {"raw_base64": raw})
        assert parsed["html_text_encoding"] == encoding, (case, parsed["html_text_encoding"])
        assert base64.b64decode(raw).partition(b"\r\n\r\n")[2] == base64.b64decode(parsed["decoded_body_base64"]) == body
        if expected:
            assert parsed["decoded_body_text"] == markup and "<title>Café</title>" in dom, case
        assert hits == before
    before = list(hits)
    audit = request(project + "/sitemap/audit", token, {"node_id": parent, "audit_level": "passive"})
    route = project + "/quickscan/" + audit["id"]
    wait_for(lambda: request(route, token)["status"] == "completed", "charset branch audit")
    report = request(route, token)
    assert report["passive_responses_submitted"] == len(controls) and report["audit_requests_sent"] == 0
    findings = {row["exchange_id"] for row in request(project + "/findings", token)
                if row["rule_id"] == "passive.cleartext_password_form" and row["exchange_id"] in captured.values()}
    assert findings == {captured[case] for case, control in controls.items() if control[-1]}
    assert hits == before
    print("Chromium and the passive audit agreed on all eight HTML charset controls. History inspection preserved the exact bytes, decoded the declared charset or BOM, and made zero target requests.")


async def check_plaintext_password_fields(tab, project, token, serve):
    cases = {
        "plain": ("<input type=password value='fixture-private'>", True),
        "mixed-case": ("<INPUT TYPE='PaSsWoRd'>", True),
        "entity": ("<input type='pass&#119;ord'>", True),
        "quoted-delimiter": ("<input title='2 > 1' type=password>", True),
        "first-password": ("<input type=password TYPE=text>", True),
        "html-in-svg": ("<svg><foreignObject><input type=password></foreignObject></svg>", True),
        "text": ("<input type=text>", False),
        "first-text": ("<input type=text TYPE=password>", False),
        "data-attribute": ("<input data-type=password>", False),
        "attribute-text": ("""<input title=" type=password " type=text>""", False),
        "prefix": ("<input type=password-reset>", False),
        "whitespace": ("<input type=' password '>", False),
        "comment": ("<!-- <input type=password> -->", False),
        "text-area": ("<textarea><input type=password></textarea>", False),
        "script-data": ("<script type='application/json'>\"<input type=password>\"</script>", False),
        "template": ("<template><input type=password></template>", False),
        "noscript": ("<noscript><input type=password></noscript>", False),
        "svg": ("<svg><input type='password'/></svg>", False),
    }
    prefix = "/password-check/"
    hits = []
    class FormSite(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            if self.path == "/":
                status = 200
                body = "".join(f'<a href="{prefix}{case}">{case}</a>' for case in cases)
            elif self.path.startswith(prefix) and self.path[len(prefix):] in cases:
                status, body = 200, cases[self.path[len(prefix):]][0]
            else:
                status, body = 404, "Missing"
            raw = ("<!doctype html><body>" + body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        def log_message(self, *args):
            pass
    origin = serve(FormSite)
    async with site_map(tab) as (evaluate, until):
        await evaluate("(()=>{const frame=document.createElement('iframe');frame.id='fixture-password-dom';document.body.append(frame)})()")
        frame = "document.querySelector('#fixture-password-dom')"
        try:
            for case, (markup, expected) in cases.items():
                html = "<!doctype html><title>" + case + "</title><body>" + markup
                await evaluate(f"{frame}.srcdoc={json.dumps(html)}")
                await until(f"{frame}.contentDocument?.title === {json.dumps(case)}", "parsed " + case)
                observed = await evaluate(f"[...{frame}.contentDocument.querySelectorAll('input')].some(el => el instanceof {frame}.contentWindow.HTMLInputElement && el.type === 'password')")
                assert observed == expected, (case, observed, expected)
        finally:
            await evaluate(f"{frame}.remove()")

    def completed(job):
        url = project + "/quickscan/" + job["id"]
        wait_for(lambda: request(url, token)["status"] != "running", "synthetic password-field job", timeout=45)
        result = request(url, token)
        assert result["status"] == "completed", result["error_text"]
        return result

    def validate(job, name):
        linked = {fid for family in job["passive_check_coverage"] for fid in family.get("finding_ids", [])}
        found = [f for f in request(project + "/findings", token)
                 if f["id"] in linked and f["rule_id"] == "passive.cleartext_password_form"]
        paths = {request(project + "/exchanges/" + f["exchange_id"], token)["summary"]["path"] for f in found}
        expected_paths = {prefix + key for key, (_, expected) in cases.items() if expected}
        print(f"{name}: {len(found)} findings; missed={sorted(expected_paths-paths)}; unexpected={sorted(paths-expected_paths)}", flush=True)
        assert paths == expected_paths and len(found) == len(paths)
        assert all("fixture-private" not in f["evidence"] and origin not in f["evidence"] for f in found)
        safe_report = json.loads(request(project + "/quickscan/" + job["id"] + "/reports/export",
            token, {"format": "json", "redact": True})["content"])
        rows = owasp_categories(safe_report["owasp_evidence"])
        assert set(rows["A04"]["passive.cleartext_password_form"]["exported_finding_ids"]) == {f["id"] for f in found}

    settings = {"target": origin, "max_depth": 1, "max_pages": 64, "requests_per_second": 50}
    captured = completed(request(project + "/quickscan", token, dict(settings, mode="crawl")))
    assert captured["pages_by_depth"] == [1, len(cases)] and captured["passive_responses_submitted"] == 0
    before = list(hits)
    audit = completed(request(project + "/sitemap/audit", token, {"node_id": origin + prefix.rstrip("/"), "audit_level": "passive"}))
    validate(audit, "Selected directory")
    assert hits == before and audit["audit_requests_sent"] == 0
    domain = completed(request(project + "/quickscan", token, dict(settings, mode="crawl_and_audit", audit_level="passive")))
    validate(domain, "Domain crawl + passive audit")
    assert domain["audit_requests_sent"] == 0
    print(f"Both audit paths agreed with Chromium on {len(cases)} static HTML controls. The selected directory audit sent zero target requests.")


def check_cookie_domain(project, token, serve, tab, cli, work):
    hits = []
    class CookieSite(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            pages = {"/.well-known/security.txt": "Contact: mailto:test@example.invalid", "/": '<a href="/account">Account</a>',
                     "/account": '<a href="/account/settings">Settings</a><a href="/account/control">Control</a>',
                     "/account/settings": "Settings", "/account/control": "Control"}
            body = pages.get(self.path, "").encode()
            self.send_response(200 if body else 404)
            if self.path in ("/account/settings", "/account/control"):
                flags = "Secure; HttpOnly" if self.path.endswith("/control") else "Secure"
                self.send_header("Set-Cookie", f"__Http-fixture=synthetic-only; {flags}")
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args):
            pass

    origin = serve(CookieSite)
    for engine in ("static", "browser"):
        queued = request(project + "/quickscan", token, {"target": origin, "mode": "crawl_and_audit",
                         "audit_level": "passive", "engine": engine, "max_depth": 2, "max_pages": 60,
                         "requests_per_second": 12.5})
        url = project + "/quickscan/" + queued["id"]
        wait_for(lambda: request(url, token)["status"] != "running", f"{engine} domain cookie audit", timeout=60)
        job = request(url, token)
        assert job["status"] == "completed" and job["pages_by_depth"] == [1, 1, 2], job["error_text"]
        assert job["requests_per_second"] == 12.5 and job["audit_requests_sent"] == 0
        before = list(hits)
        samples = job["security_metadata_samples"]
        assert len(samples) == job["metadata_responses"]["other"] == 11
        for sample in samples:
            detail = request(project + "/exchanges/" + sample["exchange_id"], token)["summary"]
            assert detail["path"] == sample["path"] and detail["status_code"] == sample["status_code"]
        assert sorted(s["status_code"] for s in samples) == [200] + [404] * 10
        if cli:
            api = project.split("/api/projects/")[0]
            output = subprocess.check_output([str(cli), "--api-url", api, "--token", token, "scan-report", job["id"]],
                                             cwd=work, text=True, timeout=10)
            assert "Security metadata responses (11 of 11 captured)" in output
            assert "Active audit requests sent 0" in output
            assert all(f"{s['path']} · HTTP {s['status_code']} · exchange {s['exchange_id']}" in output for s in samples)
        asyncio.run(open_security_metadata_response(tab, job["id"]))
        assert hits == before, "opening recorded metadata should read the local History exchange"
        host_rows = node_reports(project, token, origin + "/")
        assert all(not r["branch_crawl"] and r["mode"] == "crawl_and_audit" for r in host_rows)
        assert {r["engine"] for r in host_rows} == ({"static"} if engine == "static" else {"static", "browser"})
        assert {r["id"] for r in host_rows} <= {j["id"] for j in request(project + "/quickscan", token) if j["seed_url"].startswith(origin + "/")}

        exchanges = [request(project + "/exchanges/" + sample["exchange_id"], token)["summary"]
                     for sample in job["page_samples_by_depth"][2]]
        by_path = {ex["path"]: ex["id"] for ex in exchanges}
        assert set(by_path) == {"/account/settings", "/account/control"}
        headers = next(row for row in job["passive_check_coverage"] if row["check_id"] == "passive.security_headers")
        findings = [f for f in request(project + "/findings", token) if f["id"] in headers["finding_ids"]
                    and f["rule_id"] == "passive.rejected_cookie_attributes"]
        assert [f["exchange_id"] for f in findings] == [by_path["/account/settings"]]
        assert findings[0]["evidence"] == "Set-Cookie header #1: __Http- prefix without HttpOnly"
        bundle = json.loads(request(url + "/reports/export", token, {"format": "json", "redact": True})["content"])
        rows = owasp_categories(bundle["owasp_evidence"])
        assert rows["A02"]["passive.rejected_cookie_attributes"]["exported_finding_ids"] == [findings[0]["id"]]
        assert rows["A04"] and not rows["A05"]

        print(f"{engine} metadata report linked one HTTP 200 and ten 404 responses. Opening the saved security.txt in History sent zero target requests.")
        print(f"{engine} domain Quickscan reached depths [1, 1, 2] with {job['pages_crawled']} crawl attempts at 12.5 req/s. Only the misconfigured depth-two cookie produced a prefix finding.")


async def open_security_metadata_response(tab, job_id):
    async with site_map(tab) as (evaluate, until):
        selector = "document.querySelector('.toolbar.mono label select')"
        await until(f"[...({selector}?.options ?? [])].some(o => o.value === {json.dumps(job_id)})", "metadata report available")
        await evaluate(f"(() => {{ const el = {selector}; el.value = {json.dumps(job_id)}; el.dispatchEvent(new Event('change')); }})()")
        panel = "document.querySelector('.security-metadata-evidence')"
        await until(f"{panel}?.textContent.includes('11 of 11 captured')", "saved security metadata evidence")
        await evaluate(f"{panel}.open = true")
        assert len(await evaluate(f"[...{panel}.querySelectorAll('li')].filter(row => row.textContent.includes('HTTP 404')).map(row => row.textContent)")) == 10
        await evaluate(f"""{panel}.querySelector('button[aria-label*="security.txt"]').click()""")
        await until("[...document.querySelectorAll('.code-view')].some(el => el.textContent.includes('Contact: mailto:test@example.invalid'))",
                    "original saved security.txt response")
        await evaluate("""document.querySelector('button[title*="Site Map"]').click()""")
        await until(f"{selector}?.value === {json.dumps(job_id)}", "same metadata report after returning from History")


async def check_cookie_attributes(tab, project, token, target, hits):
    path = "/partitioned-cookie"
    seed = request(project + "/quickscan", token, {"target": target + path, "mode": "crawl",
                   "max_depth": 0, "max_pages": 1})
    def captured():
        job = request(project + "/quickscan/" + seed["id"], token)
        return job if job["status"] == "completed" else None
    job = wait_for(captured, "crawl-only cookie capture")
    capture_id = job["page_samples_by_depth"][0][0]["exchange_id"]
    assert job["passive_responses_submitted"] == 0
    assert not any(f["exchange_id"] == capture_id for f in request(project + "/findings", token))
    before = list(hits)
    audit = request(project + "/sitemap/audit", token, {"node_id": target + path, "audit_level": "passive"})
    def finished():
        job = request(project + "/quickscan/" + audit["id"], token)
        return job if job["status"] == "completed" else None
    result = wait_for(finished, "selected passive cookie audit")
    assert result["passive_responses_submitted"] == 1 and result["audit_requests_sent"] == 0 and hits == before
    matching = [f for f in request(project + "/findings", token)
                if f["exchange_id"] == capture_id and f["rule_id"] == "passive.rejected_cookie_attributes"]
    assert len(matching) == 1, len(matching)
    assert matching[0]["evidence"].splitlines() == [
        "Set-Cookie header #2: Partitioned without Secure",
        "Set-Cookie header #4: SameSite=None without Secure",
        "Set-Cookie header #6: __Http- prefix without HttpOnly",
        "Set-Cookie header #7: __Http- prefix without Secure",
        "Set-Cookie header #9: __Host-Http- prefix without HttpOnly",
        "Set-Cookie header #10: __Http- prefix without HttpOnly",
        "Set-Cookie header #12: __Host- prefix without Path=/",
    ]
    missing, = [f for f in request(project + "/findings", token)
                if f["exchange_id"] == capture_id and f["rule_id"] == "passive.insecure_cookie"]
    assert missing["evidence"].splitlines() == [f"Set-Cookie header #{i} omits HttpOnly" for i in (1, 2, 4, 6, 9, 10, 11)]
    family = next(row for row in result["passive_check_coverage"] if row["check_id"] == "passive.security_headers")
    assert {matching[0]["id"], missing["id"]}.issubset(family["finding_ids"])
    assert hits == before
    async with site_map(tab) as (evaluate, until):
        await evaluate(f"setTimeout(() => location.assign({json.dumps(target + path)}), 0)")
        await until(f"location.pathname === {json.dumps(path)} && document.readyState === 'complete'", "browser cookie control")
        names = await evaluate("document.cookie.split(';').map(pair => pair.trim().split('=')[0])")
        assert "chip_accepted" in names and "chip_rejected" not in names, names
        assert "same_rejected" not in names, names
    async with websockets.connect(tab["webSocketDebuggerUrl"]) as socket:
        await socket.send(json.dumps({"id": 1, "method": "Network.getCookies", "params": {"urls": [target + path, target + "/nested"]}}))
        data = json.loads(await asyncio.wait_for(socket.recv(), timeout=5))
        stored = {cookie["name"]: cookie for cookie in data["result"]["cookies"]}
        assert stored["same_accepted"]["httpOnly"] and stored["same_accepted"]["secure"]
        assert "same_rejected" not in stored and "chip_rejected" not in stored
        for name in ("__Http-good", "__Host-Http-good"):
            assert stored[name]["httpOnly"] and stored[name]["secure"]
        assert "ordinary__Http-good" in stored
        assert not {"__Http-no-http", "__Http-no-sec", "__Host-Http-no-http", "__hTtP-case", "__Host-Http-wrong-path"} & stored.keys()
    print("Chrome stored the Secure partitioned cookie and rejected the paired cookie without Secure. The saved-response audit matched Chromium on all eight HTTP prefix controls and reported the affected ordinals without sending target traffic.")

async def check_missing_metadata(tab, project, token, target, hits, cli, api, work):
    for engine in ("static", "browser"):
        branch = target + "/mapcheck-" + engine
        seed = request(project + "/quickscan", token, {"target": branch + "/", "mode": "crawl", "max_depth": 0, "max_pages": 1})
        wait_for(lambda: request(project + "/quickscan/" + seed["id"], token)["status"] != "running", "capture metadata branch")
        job = request(project + "/sitemap/crawl", token, {"node_id": branch, "mode": "crawl", "engine": engine, "max_depth": 1, "max_pages": 16})
        url = project + "/quickscan/" + job["id"]
        wait_for(lambda: request(url, token)["status"] != "running", f"{engine} metadata response gap", timeout=45)
        saved = request(url, token)
        assert saved["status"] == "incomplete" and saved["metadata_responses_missing"] == 1, saved
        assert saved["navigation_responses_missing"] == 0 and saved["metadata_responses"]["discovery"] == 1, saved
        assert saved["branch_start_url_count"] == 2, saved
        prefix = urlsplit(branch).path
        assert prefix + "/closed-map.xml" in hits and prefix + "/absent.xml" in hits
        before = list(hits)
        exported = request(url + "/reports/export", token, {"format": "html", "redact": True})
        message = "Metadata attempts without a captured response: 1"
        assert exported["scan_coverage"]["metadata_responses_missing"] == 1 and message in exported["content"]
        if cli:
            output = subprocess.check_output([str(cli), "--api-url", api, "--token", token, "scan-report", job["id"]], cwd=work, text=True, timeout=10,
                                             env={"HOME": str(work), "SPIDERTRON_NO_AUTO_UPDATE": "1"})
            assert message in output and "Branch starting URLs supplied: 2." in output
        async with site_map(tab) as (evaluate, until):
            selector = "document.querySelector('.toolbar.mono label select')"
            await until(f"[...({selector}?.options ?? [])].some(o => o.value === {json.dumps(job['id'])})", "metadata report in selector")
            await evaluate(f"(() => {{ const el = {selector}; el.value = {json.dumps(job['id'])}; el.dispatchEvent(new Event('change')); }})()")
            await until(f"document.querySelector('.crawl-depth-report')?.textContent.includes({json.dumps(message)})", "missing metadata in Site Map")
            assert await evaluate("document.querySelector('.crawl-depth-report').textContent.includes('Branch starting URLs supplied: 2.')")
        assert hits == before
    print("Static and browser Site Map branches reported the dropped sitemap response, captured the 404 control, and showed incomplete coverage in the CLI, UI and exported report.")


async def check_empty_depth_report(tab, job_id, message, missing):
    async with site_map(tab) as (evaluate, until):
        selector = "document.querySelector('.toolbar.mono label select')"
        await until(f"[...({selector}?.options ?? [])].some(o => o.value === {json.dumps(job_id)})", "saved crawl in report selector")
        await evaluate(f"(() => {{ const el = {selector}; el.value = {json.dumps(job_id)}; el.dispatchEvent(new Event('change')); }})()")
        panel = "document.querySelector('.crawl-depth-report')"
        await until(f"{panel}?.textContent.includes({json.dumps(message)})", "empty depth explanation for the selected crawl")
        await evaluate(f"{panel}.open = true")
        content = await evaluate(f"{panel}.innerText")
        assert message in content and f"Navigation attempts without a captured response: {missing}" in content, content
        assert not await evaluate(f"Boolean({panel}.querySelector('tbody tr'))")


async def download_failed_crawl(tab, job_id):
    async with site_map(tab) as (evaluate, until):
        action = "[...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'Open crawl report')"
        await until(f"Boolean({action})", "failed crawl report action")
        await evaluate(f"{action}.click()")
        await until("document.body.innerText.includes('Scan status failed')", "failed crawl status")
        await until("document.querySelector('.saved-report-depth')?.innerText.includes('Navigation attempts without a captured response: 1')", "missing response in the opened report")
        assert not await evaluate("Boolean(document.querySelector('.saved-report-depth tbody tr'))")
        await download_json(evaluate, until, job_id)
        assert await evaluate("window.fixtureExport.findings") == []
        assert await evaluate("window.fixtureExport.scan_coverage.navigation_responses_missing") == 1
        assert await evaluate("window.fixtureExport.scan_coverage.status") == "failed"
        await evaluate("""document.querySelector('button[title*="Site Map"]').click()""")


async def check_capped_branch_queue(tab, project, token, target, hits):
    for case, expected in (
        ("mixed", "queued navigation URLs 1, metadata URLs 1, shallowest queued navigation depth 1"),
        ("single", "queued navigation URLs 1, metadata URLs 0, shallowest queued navigation depth 1"),
        ("metadata", "queued navigation URLs 0, metadata URLs 1"),
        ("empty", ""),
    ):
        path = "/capped-" + case
        seed = request(project + "/quickscan", token, {"target": target + path, "mode": "crawl", "max_depth": 0, "max_pages": 1})
        wait_for(lambda: request(project + "/quickscan/" + seed["id"], token)["status"] == "completed", "capture branch seed")
        for engine in ("static", "browser"):
            before = len(hits)
            job = request(project + "/sitemap/crawl", token, {"node_id": target + path, "mode": "crawl",
                          "engine": engine, "max_pages": 1, "max_depth": 2, "requests_per_second": 50})
            url = project + "/quickscan/" + job["id"]
            wait_for(lambda: request(url, token)["status"] != "running", "capped branch")
            result = request(url, token)
            assert result["status"] == ("incomplete" if expected else "completed"), result["error_text"]
            assert result["pages_by_depth"] == [1] and result["pages_crawled"] == 1
            assert hits[before:] == [path], hits[before:]
            if expected:
                assert result["error_text"].endswith("(" + expected + ")"), result["error_text"]
            else:
                assert not result["error_text"]
            remaining = {
                "mixed": {"navigation_urls": 1, "metadata_urls": 1, "shallowest_navigation_depth": 1},
                "single": {"navigation_urls": 1, "metadata_urls": 0, "shallowest_navigation_depth": 1},
                "metadata": {"navigation_urls": 0, "metadata_urls": 1},
            }.get(case)
            captured = list(hits)
            for fmt in ("json", "sarif", "html"):
                export = request(url + "/reports/export", token, {"format": fmt, "redact": True})
                content = export["content"]
                stop = export["scan_coverage"].get("page_limit_stop")
                assert stop == ({"max_pages": 1, "remaining": remaining} if remaining else None)
                assert target not in content and path not in content
                if fmt == "json":
                    assert json.loads(content)["scan_coverage"] == export["scan_coverage"]
                elif fmt == "sarif":
                    assert json.loads(content)["runs"][0]["properties"]["scan_coverage"] == export["scan_coverage"]
                elif remaining:
                    assert "Page limit of 1 reached." in content
                    assert f"<dt>Queued navigation URLs</dt><dd>{remaining['navigation_urls']}</dd>" in content
                    assert f"<dt>Queued metadata URLs</dt><dd>{remaining['metadata_urls']}</dd>" in content
                    assert ("<dt>Shallowest queued navigation depth</dt><dd>1</dd>" in content) == (case != "metadata")
                else:
                    assert "Page limit of" not in content
            assert hits == captured
            if case == "mixed":
                async with site_map(tab) as (evaluate, until):
                    bar = "document.querySelector('.toolbar.mono')"
                    select = f"{bar}?.querySelector('select')"
                    await until(f"[...({select}?.options ?? [])].some(o => o.value === {json.dumps(job['id'])})", "saved capped report")
                    await evaluate(f"(() => {{ const s = {select}; s.value = {json.dumps(job['id'])}; s.dispatchEvent(new Event('change')); }})()")
                    await until(f"{bar}?.innerText.includes({json.dumps(expected)})", "queue counts in the displayed branch report")
                    action = "[...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'Open crawl report')"
                    await evaluate(f"{action}.click()")
                    await until(f"document.querySelector('.saved-report-stop')?.innerText.includes({json.dumps(expected)})", "page limit in the opened branch report")
                    assert hits == captured

    print("Static and browser branch reports counted unrequested navigation and metadata URLs at the page cap, including a single pending child. An empty queue completed at the same cap. Only each seed was fetched.")


def check_saved_cli_reports(cli, api, project, token, target, empty_pid, hits, work):
    def run(*args, check=True):
        return subprocess.run([str(cli), "--api-url", api, "--token", token, *args], cwd=work,
            env={"HOME": str(work), "SPIDERTRON_NO_AUTO_UPDATE": "1"}, capture_output=True, text=True, timeout=15, check=check)

    started = json.loads(run("--json", "quickscan", target + "/read-only-report", "--mode", "crawl",
                             "--max-pages", "1", "--max-depth", "0", "--no-wait").stdout)
    wait_for(lambda: request(project + "/quickscan/" + started["id"], token)["status"] != "running", "background CLI crawl")
    jobs = request(project + "/quickscan", token)
    before = list(hits)
    ids = {job["id"] for job in jobs}
    listing = run("scan-report").stdout.splitlines()
    assert {line.split()[0] for line in listing} == ids
    from_json = json.loads(run("--json", "scan-report").stdout)
    assert {j["id"]: j for j in from_json} == {j["id"]: j for j in jobs}
    assert "depth=0/0" in run("scan-report", started["id"]).stdout
    capped = next(j for j in jobs if j["branch_path_prefix"] and "queued navigation URLs 1" in j["error_text"])
    report = run("scan-report", capped["id"]).stdout
    assert "Site Map crawl " + capped["id"] in report and "depth=0/2" in report and capped["error_text"] in report
    assert "Crawl mode crawl" in report and "Job rate limit 50 req/s" in report
    audited = next(j for j in jobs if j["operation"] == "selected_audit" and j["findings_count"] > 0)
    report = run("scan-report", audited["id"]).stdout
    assert "Site Map audit " + audited["id"] in report and "Items processed" in report and "depth=" not in report
    assert "Audit level passive" in report and "Stored responses only" in report
    for row in audited["passive_check_coverage"]:
        expected = f"{row['check_id']} responses={row['responses_inspected']} findings_created={row['findings_created']}"
        assert expected in report, report
    assert json.loads(run("--json", "scan-report", audited["id"]).stdout) == audited
    assert "No saved scan reports" in run("--project", empty_pid, "scan-report").stdout
    wrong = run("--project", empty_pid, "scan-report", audited["id"], check=False)
    assert wrong.returncode and "404" in wrong.stderr
    assert hits == before and {j["id"] for j in request(project + "/quickscan", token)} == ids
    print("The CLI reopened a --no-wait crawl, a capped branch and a saved passive audit. JSON matched the daemon; a second project could not read the job. Reading reports created no jobs or target requests.")


def check_depth_samples(project, token, job):
    assert job["metadata_responses"] == {"discovery": 6, "other": 0}, job["metadata_responses"]
    assert job["http_status_counts_by_depth"] == [{"200": 2}, {"200": 1}, {"403": 1}], job
    by_depth = []
    for count, samples in zip(job["pages_by_depth"], job["page_samples_by_depth"], strict=True):
        assert len(samples) == min(count, 8)
        paths = []
        for sample in samples:
            saved = request(project + "/exchanges/" + sample["exchange_id"], token)["summary"]
            assert saved["sequence_num"] == sample["sequence_num"]
            paths.append(saved["path"])
        by_depth.append(sorted(paths))
    assert by_depth == [["/", "/mapped"], ["/child"], ["/grandchild"]], by_depth


def exercise(binary, chrome, cli=None, tree_viewport=None):
    hits = []
    arrivals = []
    reports = []

    class Target(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/policy-reports":
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 16384:
                self.send_error(400)
                return
            report = json.loads(self.rfile.read(length))["csp-report"]
            reports.append((urlsplit(report["document-uri"]).path, report["disposition"], report["effective-directive"]))
            self.send_response(204)
            self.end_headers()

        def do_GET(self):
            arrivals.append(time.monotonic())
            hits.append(self.path)
            if self.path.endswith(("/closed", "/closed-map.xml")) or (self.path == "/response-check/mixed" and hits.count(self.path) == 2):
                self.close_connection = True
                return
            if self.path == "/response-check/no-content":
                self.send_response(204)
                self.end_headers()
                return
            pages = {"/": b"<script>fetch(['render-only','metadata.xml'].join('-'))</script>", "/sitemap.xml": b"<urlset><url><loc>/mapped</loc></url></urlset>",
                     "/mapped": b'<a href="/child">child</a>', "/child": b'<a href="/grandchild">grandchild</a>',
                     "/grandchild": b'<a href="/too-deep">beyond</a>'}
            for prefix in ("/gap-static", "/gap-browser"):
                pages[prefix] = f'<a href="{prefix}/closed">Closed</a><a href="{prefix}/denied">Denied</a>'.encode()
            for prefix in ("/mapcheck-static", "/mapcheck-browser"):
                pages[prefix + "/"] = f'<a href="{prefix}/closed-map.xml">Map</a><a href="{prefix}/absent.xml">Absent</a>'.encode()
            if self.path in ("/gap-static/denied", "/gap-browser/denied"):
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            pages.update({"/depth-report": b'<a href="/depth-report/child">Child</a>',
                          "/depth-report/child": b'<a href="/depth-report/grandchild">Grandchild</a>',
                          "/depth-report/grandchild": b"Done"})
            pages.update({"/response-check/metadata": b"sample", "/response-check/ok": b"ok", "/response-check/mixed": b"first response"})
            for case in ("mixed", "single", "metadata", "empty"):
                prefix = "/capped-" + case
                parts = [b'<a href="/outside-capped-branch">Sibling</a>']
                if case in {"mixed", "single"}:
                    parts.extend([f'<a href="{prefix}/child">Child</a>'.encode()] * 2)
                if case in {"mixed", "metadata"}:
                    parts.append(f'<a href="{prefix}/sitemap.xml">Sitemap</a>'.encode())
                pages[prefix] = b"".join(parts)
            body = pages.get(self.path, b"missing")
            if self.path == "/repeat-response":
                self.send_response_only(200)
                self.send_header("Content-Type", "application/json")
                if hits.count(self.path) > 1:
                    self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
                return
            if self.path.startswith("/media-fixture/"):
                media_types = {"html": "Text/HTML; charset=utf-8",
                               "binary-with-parameter": 'application/octet-stream; profile="text/html"',
                               "vendor-json": "application/vnd.example+json; charset=utf-8", "text-json": "text/json",
                               "script": "application/x-javascript", "lookalike": "application/notjavascript"}
                self.send_response(200)
                self.send_header("Content-Type", media_types[self.path.rsplit("/", 1)[1]])
                self.send_header("Cache-Control", "public")
                self.send_header("Set-Cookie", "media_fixture=synthetic; Secure; HttpOnly")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
                return
            if self.path.startswith("/inline-policy/"):
                case = self.path.rsplit("/", 1)[1]
                self.send_response(200)
                for policy in INLINE_POLICIES[case][0]:
                    self.send_header("Content-Security-Policy", policy)
                body = b"<title>Original</title><script>document.title = 'Script ran'</script>"
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/frame-policy/"):
                case = self.path.rsplit("/", 1)[1]
                policies, xfo, report_only, _ = FRAME_POLICIES[case]
                body = f'<img src="/policy-image/frame-{case}.svg">'.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                for value in xfo:
                    self.send_header("X-Frame-Options", value)
                for policy in policies:
                    name = "Content-Security-Policy-Report-Only" if report_only else "Content-Security-Policy"
                    self.send_header(name, policy)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/policy-image/"):
                body = b'<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>'
                self.send_response(200)
                self.send_header("Content-Type", "image/svg+xml")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/policy-fixture/"):
                case = self.path.rsplit("/", 1)[1]
                body = b"{}" if case == "json" else f'<img src="/policy-image/{case}.svg">'.encode()
                self.send_response(404 if case == "error" else 200)
                if case in {"empty", "mixed", "error", "json"}:
                    self.send_header("Content-Security-Policy", " ; , ; ")
                if case in {"protected", "mixed", "both"}:
                    self.send_header("Content-Security-Policy", "img-src 'none'")
                if case in {"report-only", "both"}:
                    self.send_header("Content-Security-Policy-Report-Only", "img-src 'none'; report-uri /policy-reports")
                self.send_header("Content-Type", "application/json" if case == "json" else "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/partitioned-cookie":
                self.send_response(200)
                self.send_header("Set-Cookie", "chip_accepted=synthetic-cookie-value; Secure; Partitioned; Path=/")
                self.send_header("Set-Cookie", "chip_rejected=synthetic-cookie-value; Partitioned; Path=/")
                self.send_header("Set-Cookie", "same_accepted=synthetic-cookie-value; Secure; HttpOnly; SameSite=None; Path=/")
                self.send_header("Set-Cookie", "same_rejected=synthetic-cookie-value; SameSite=None; Path=/")
                for name, attributes in (
                    ("__Http-good", "Secure; HttpOnly"), ("__Http-no-http", "Secure"), ("__Http-no-sec", "HttpOnly"),
                    ("__Host-Http-good", "Secure; HttpOnly; Path=/"), ("__Host-Http-no-http", "Secure; Path=/"),
                    ("__hTtP-case", "Secure"), ("ordinary__Http-good", "Secure"),
                    ("__Host-Http-wrong-path", "Secure; HttpOnly; Path=/nested"),
                ):
                    self.send_header("Set-Cookie", f"{name}=synthetic-cookie-value; {attributes}")
                body = b"cookie control"
            else:
                self.send_response(403 if self.path == "/grandchild" else (200 if self.path in pages else 404))
            if self.path in {"/mapped", "/response-check/ok"}:
                self.send_header("X-Content-Type-Options", "nosniff")
            if self.path == "/response-check/ok":
                self.send_header("Content-Security-Policy", "default-src 'none'")
                self.send_header("X-Frame-Options", "DENY")
            content_type = {"/sitemap.xml": "application/xml", "/response-check/mixed": "application/json"}
            self.send_header("Content-Type", content_type.get(self.path, "text/html"))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args):
            pass

    class Static(SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

    with ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(ignore_cleanup_errors=True)))
        def serve(handler):
            server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), handler))
            Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
            return f"http://127.0.0.1:{server.server_port}"

        target = serve(Target)
        ui = serve(partial(Static, directory=str(DIST)))
        token = secrets.token_hex(24)
        def start_node(log_name):
            logfile = work / log_name
            log = stack.enter_context(logfile.open("wb"))
            daemon = stack.enter_context(subprocess.Popen(
                [str(binary), "--db", str(work / "test.db"), "--no-auto-update",
                 "--api-addr", "127.0.0.1:0", "--proxy-addr", "127.0.0.1:0"],
                cwd=work, env={"SPIDERTRON_TOKEN": token, "SPIDERTRON_CHROME": chrome or "", "HOME": str(work), "TMPDIR": str(work)}, stdout=log, stderr=log))
            stack.callback(daemon.kill)
            api = wait_for(lambda: re.search(rb"api=(http://127\.0\.0\.1:\d+), proxy=", logfile.read_bytes()),
                           "daemon API").group(1).decode()
            return daemon, api

        daemon, api = start_node("daemon.log")
        project = api + "/api/projects/" + request(api + "/api/projects", token)["active_project_id"]
        if tree_viewport:
            pid = project.rsplit("/", 1)[1]
            with sqlite3.connect(work / "test.db") as db:
                db.executemany("""INSERT INTO exchanges
                    (id, project_id, sequence_num, scheme, host, port, method, path, status_code,
                     req_len, resp_len, req_raw, resp_raw, created_at_ms)
                    VALUES (?, ?, ?, 'http', 'tree.fixture.invalid', 80, 'GET', ?, 200, 0, 0, x'', x'', ?)""",
                    ((f"fixture-{n}", pid, n, f"/area-{n % 100:02}/endpoint-{n:06}", n)
                     for n in range(1, 100001)))
        else:
            seed = request(project + "/quickscan", token, {"target": target, "mode": "crawl", "max_pages": 1})
            wait_for(lambda: request(project + "/quickscan/" + seed["id"], token)["status"] in {"incomplete", "completed"},
                     "capture root before child links")
            assert hits == ["/"], hits
            empty_project = request(api + "/api/projects", token, {"name": "Empty report control", "activate": False})
        if tree_viewport == "webkit":
            inspect_large_tree_webkit(f"{ui}/?api={api}&token={token}")
            assert not hits
            return
        profile = work / "profile"
        browser = stack.enter_context(subprocess.Popen(
            [chrome, "--headless=new", "--no-sandbox", "--disable-background-networking", "--disable-dev-shm-usage",
             "--remote-debugging-port=0", f"--user-data-dir={profile}", f"{ui}/?api={api}&token={token}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        stack.callback(browser.terminate)
        port_file = profile / "DevToolsActivePort"
        wait_for(port_file.is_file, "Chromium")
        port = int(port_file.read_text().splitlines()[0])
        tabs = request(f"http://127.0.0.1:{port}/json/list")
        tab = next(t for t in tabs if t["type"] == "page" and t["url"].startswith(ui))
        if tree_viewport:
            asyncio.run(inspect_large_tree(tab))
            assert not hits
            return

        try:
            asyncio.run(inspect(tab, target, hits, arrivals, empty_project["id"]))
        except AssertionError:
            print("Saved jobs:", [(j["id"], j["status"], j["operation"]) for j in request(project + "/quickscan", token)], flush=True)
            raise
        jobs = request(project + "/quickscan", token)
        assert len(jobs) == 4
        crawl = next(job for job in jobs if job["operation"] == "crawl" and job["id"] != seed["id"])
        audits = sorted((job for job in jobs if job["operation"] == "selected_audit"),
                       key=lambda job: job["created_at_ms"])
        assert len(audits) == 2
        assert all("navigation_responses_missing" not in audit and "metadata_responses_missing" not in audit for audit in audits)
        samples = []
        for audit in audits:
            assert audit["passive_responses_submitted"] == 1 and audit["audit_requests_sent"] == 0
            checks = {row["check_id"]: row for row in audit["passive_check_coverage"]}
            headers = checks["passive.security_headers"]
            disclosures = checks["passive.secrets_and_disclosures"]
            assert headers["responses_inspected"] == disclosures["responses_inspected"] == 1
            sample, = headers["recent_responses"]
            clear, = disclosures["recent_responses"]
            assert clear["exchange_id"] == sample["exchange_id"] and clear["signals_detected"] == 0
            assert all(headers[key] == sample[key] for key in
                       ("signals_detected", "findings_created", "findings_suppressed", "storage_errors"))
            assert headers["signals_detected"] > 0 and headers["storage_errors"] == 0
            samples.append(sample)
        first, second = samples
        assert first["findings_created"] == first["signals_detected"] and first["findings_suppressed"] == 0
        assert second["findings_created"] == 0 and second["findings_suppressed"] == first["signals_detected"]
        assert second["exchange_id"] == first["exchange_id"]
        assert first["page_header_checks"] == second["page_header_checks"] == {
            "missing_csp": True, "missing_clickjacking_protection": True, "missing_x_content_type_options": False,
        }
        findings = {f["rule_id"] for f in request(project + "/findings", token) if f["exchange_id"] == first["exchange_id"]}
        for rule, signal in first["page_header_checks"].items():
            assert (f"passive.{rule}" in findings) == signal, (rule, signal, findings)
        assert crawl["pages_by_depth"] == [2, 1, 1] and crawl["mode"] == "crawl"
        assert "/too-deep" not in hits and {"/sitemap.xml", "/mapped", "/child", "/grandchild"} <= set(hits)
        audit_only_paths = {"/.well-known/security.txt", "/.git/config", "/.git/HEAD", "/.git/index",
                           "/.env", "/.htpasswd", "/web.config", "/appsettings.json", "/actuator/env",
                           "/phpinfo.php", "/server-status?auto"}
        assert audit_only_paths.isdisjoint(hits), hits
        before_retry = list(hits)
        check_finding_write_failure(project, token, target + "/child", work / "test.db", tab)
        assert hits == before_retry
        check_response_selection(project, token, target, hits, tab, work / "test.db", cli)
        check_depth_samples(project, token, crawl)
        assert "/render-only-metadata.xml" not in hits
        before_browser = len(hits)
        browser_job = request(project + "/quickscan", token, {"target": target, "mode": "crawl", "engine": "browser",
                                                               "max_depth": 2, "max_pages": 100, "requests_per_second": 20})
        url = project + "/quickscan/" + browser_job["id"]
        wait_for(lambda: request(url, token)["status"] != "running", "rendered crawl depth samples")
        result = request(url, token)
        assert result["status"] == "completed", result["error_text"]
        assert audit_only_paths.isdisjoint(hits[before_browser:]), hits[before_browser:]
        check_depth_samples(project, token, result)
        if cli:
            before = list(hits)
            for job in (crawl, result):
                report = subprocess.run([str(cli), "--api-url", api, "--token", token, "scan-report", job["id"]],
                    cwd=work, text=True, capture_output=True, timeout=10,
                    env={"HOME": str(work), "SPIDERTRON_NO_AUTO_UPDATE": "1"})
                assert report.returncode == 0
                rows = [line for line in report.stdout.splitlines() if line.startswith("HTTP responses at depth ")]
                assert rows == ["HTTP responses at depth 0 (200=2)", "HTTP responses at depth 1 (200=1)",
                                "HTTP responses at depth 2 (403=1)"], rows
            assert hits == before
            print("The CLI showed the saved depth-two HTTP 403 in both static and browser reports with zero target requests.")
        assert "/render-only-metadata.xml" in hits[before_browser:]
        assert result["browser_requests_sent"] > sum(result["pages_by_depth"]) + sum(result["metadata_responses"].values())
        print("Static and browser jobs each captured four navigation pages, six discovery metadata responses and zero automatic audit metadata requests. The browser also fetched a metadata-like subresource outside those counts.")
        asyncio.run(check_busy_project_selection(tab, project, token, target + "/mapped", crawl["id"], hits))
        asyncio.run(check_exchange_findings(tab, project, token, target, hits, empty_project["id"], cli, work))
        check_passive_media(project, token, target, hits)
        asyncio.run(check_csp_headers(tab, project, token, target, hits, reports))
        asyncio.run(check_frame_policies(tab, project, token, target, hits))
        reviewed_policies = asyncio.run(check_inline_policies(tab, project, token, target, hits))
        failed = request(project + "/quickscan", token, {"target": target + "/response-check/closed",
                         "mode": "crawl", "max_pages": 1, "max_depth": 0})
        failed_url = project + "/quickscan/" + failed["id"]
        wait_for(lambda: request(failed_url, token)["status"] != "running", "response-less navigation")
        failed = request(failed_url, token)
        assert failed["status"] == "failed" and failed["navigation_responses_missing"] == 1
        assert failed["pages_crawled"] == 1 and not failed["pages_by_depth"]
        assert failed["metadata_responses"] == {"discovery": 0, "other": 0}
        asyncio.run(check_empty_depth_report(tab, failed["id"], "No navigation page response has been captured.", 1))
        before_download = list(hits)
        asyncio.run(download_failed_crawl(tab, failed["id"]))
        assert hits == before_download
        # Each engine starts with only its root recorded in the Site Map.
        for engine in ("static", "browser"):
            prefix = "/gap-" + engine
            seed = request(project + "/quickscan", token, {"target": target + prefix,
                           "mode": "crawl", "max_depth": 0, "max_pages": 1})
            wait_for(lambda: request(project + "/quickscan/" + seed["id"], token)["status"] != "running", "capture gap fixture seed")
            before = len(hits)
            job = request(project + "/sitemap/crawl", token, {"node_id": target + prefix, "mode": "crawl",
                          "engine": engine, "max_depth": 1, "max_pages": 80, "requests_per_second": 50})
            url = project + "/quickscan/" + job["id"]
            wait_for(lambda: request(url, token)["status"] != "running", f"{engine} partial response capture", timeout=45)
            gap = request(url, token)
            listed = node_reports(project, token, target + prefix)
            assert [row["id"] for row in listed] == [gap["id"]] and listed[0]["status"] == "incomplete"
            assert listed[0]["branch_crawl"] and listed[0]["engine"] == engine
            assert gap["id"] not in {row["id"] for row in node_reports(project, token, target + "/")}
            assert not node_reports(project, token, target + prefix + "/denied")
            assert not node_reports(api + "/api/projects/" + empty_project["id"], token, target + prefix)
            assert gap["status"] == "incomplete" and gap["navigation_responses_missing"] == 1, gap
            assert gap["pages_by_depth"] == [1, 1] and gap["http_status_counts_by_depth"] == [{"200": 1}, {"403": 1}], gap["http_status_counts_by_depth"]
            assert prefix + "/closed" in hits[before:] and prefix + "/denied" in hits[before:]
            if cli:
                before_report = list(hits)
                report = subprocess.run([str(cli), "--api-url", api, "--token", token, "scan-report", job["id"]],
                                        cwd=work, text=True, capture_output=True, timeout=10, check=True)
                assert "Navigation attempts without a captured response: 1" in report.stdout and hits == before_report
            before_export = list(hits)
            coverage = {"activity": "crawl", "status": "incomplete", "pages_by_depth": [1, 1],
                        "http_status_counts_by_depth": [{"200": 1}, {"403": 1}],
                        "navigation_responses_missing": 1, "metadata_responses_missing": 0,
                        "audit_requests_sent": 0, "passive_responses_submitted": 0}
            for fmt in ("json", "sarif", "html"):
                exported = request(url + "/reports/export", token, {"format": fmt, "redact": True})
                assert exported["scan_coverage"] == coverage and exported["findings_count"] == 0
                content = exported["content"]
                assert target not in content and prefix not in content
                if fmt == "json":
                    assert json.loads(content)["scan_coverage"] == coverage
                    assert not any(owasp_categories(json.loads(content)["owasp_evidence"]).values())
                elif fmt == "sarif":
                    assert json.loads(content)["runs"][0]["properties"]["scan_coverage"] == coverage
                else:
                    assert "Scan status <strong>incomplete</strong>" in content and "<td>1</td><td>1</td>" in content
                    assert "<th>HTTP responses by status</th>" in content
                    assert "<tr><td>0</td><td>1</td><td>200 × 1</td></tr>" in content
                    assert "<tr><td>1</td><td>1</td><td>403 × 1</td></tr>" in content
                    assert "Navigation attempts without a captured response: 1" in content
            if cli:
                flat = subprocess.run([str(cli), "--api-url", api, "--token", token, "report", "--job-id",
                                      gap["id"], "--format", "csv"], cwd=work, text=True, capture_output=True,
                                      timeout=10, check=True)
                assert flat.stderr.strip() == "Scan status incomplete" and flat.stdout.startswith("id,rule_id,")
                assert list(csv.DictReader(io.StringIO(flat.stdout))) == []
            assert hits == before_export
        print("Static and browser branch reports counted one missing child response and retained the HTTP 403 at depth one.")
        asyncio.run(check_missing_metadata(tab, project, token, target, hits, cli, api, work))
        if cli:
            def cli_crawl(operation, path, depth, pages):
                result = subprocess.run([str(cli), "--api-url", api, "--token", token, operation,
                    target + path, "--mode", "crawl", "--max-depth", str(depth), "--max-pages", str(pages),
                    "--requests-per-second", "50"], cwd=work, env={"HOME": str(work), "SPIDERTRON_NO_AUTO_UPDATE": "1"},
                    capture_output=True, text=True, timeout=30, check=True)
                return result.stdout, result.stderr

            for operation in ("quickscan", "sitemap-crawl"):
                output, _ = cli_crawl(operation, "/sitemap.xml", 0, 1)
                assert "navigation_pages=0 discovery_metadata=1 other_metadata=0" in output, output
                assert "HTTP responses at depth" not in output, output
                assert "observed_depth=none depth_limit=0" in output and "Navigation pages by depth:" not in output, output
            metadata_job = re.search(r"Site Map crawl (\S+) \[", output).group(1)
            asyncio.run(check_empty_depth_report(tab, metadata_job, "Only metadata responses have been captured.", 0))
            limited_output, reason = cli_crawl("quickscan", "/depth-report", 2, 1)
            assert "[incomplete]" in limited_output and "depth=0/2" in limited_output and "page limit" in reason, (limited_output, reason)
            assert "Navigation pages by depth: 0=1" in limited_output, limited_output
            for operation in ("sitemap-crawl", "quickscan"):
                output, _ = cli_crawl(operation, "/depth-report", 2, 50)
                assert "depth=2/2" in output and "[completed]" in output, output
                job_id = re.search(r"(?:Site Map crawl|Quickscan) (\S+) \[", output).group(1)
                job = request(project + "/quickscan/" + job_id, token)
                counts = job["pages_by_depth"]
                assert len(counts) == 3 and all(n > 0 for n in counts), job
                rows = ", ".join(f"{depth}={count}" for depth, count in enumerate(counts))
                assert "Navigation pages by depth: " + rows in output, output
                for depth, statuses in enumerate(job["http_status_counts_by_depth"]):
                    counts = ", ".join(f"{status}={count}" for status, count in sorted(statuses.items()))
                    assert f"HTTP responses at depth {depth} ({counts})" in output, output
            print("Both CLI crawl commands distinguished metadata-only captures from observed depth. A one-page budget reported depth 0/2 and its stop reason. The domain and branch crawls reported the actual page counts through depth two.")
        asyncio.run(check_capped_branch_queue(tab, project, token, target, hits))
        if cli:
            check_saved_cli_reports(cli, api, project, token, target, empty_project["id"], hits, work)
        check_report_write_failure(project, token, target, work / "test.db", hits)
        check_throttled_browser_cancel(api + "/api/projects", token, serve)
        asyncio.run(check_passive_body_decoding(tab, project, token, serve, cli, work))
        check_disclosure_byte_offsets(project, token, serve)
        check_saved_html_charsets(project, token, serve, chrome, work)
        asyncio.run(check_plaintext_password_fields(tab, project, token, serve))
        wide_id, last_page = check_wide_crawl_pages(tab, project, token, serve, api + "/api/projects/" + empty_project["id"], work / "test.db", cli)
        # The cookie fixture leaves the workbench tab on the target origin.
        check_cookie_domain(project, token, serve, tab, cli, work)
        metadata_job = request(project + "/quickscan", token)[0]
        assert len(metadata_job["security_metadata_samples"]) == 11
        asyncio.run(check_cookie_attributes(tab, project, token, target, hits))
        if cli:
            browser.terminate()
            browser.wait(timeout=10)
            persisted = request(project + "/quickscan", token)
            latest = persisted[0]
            before_restart = list(hits)
            daemon.terminate()
            daemon.wait(timeout=10)
            key = "quickscan_jobs:" + latest["project_id"]
            damaged = dict(latest, id="damaged-report", pages_crawled="unknown")
            misplaced = dict(latest, id="misplaced-report", project_id=empty_project["id"])
            stale = dict(latest, id="interrupted-report", status="running", phase="crawl",
                         error_text="existing stop detail", fixture_extension=True)
            stale.pop("security_metadata_samples", None)
            stale.pop("metadata_responses", None)
            stale.pop("navigation_responses_missing", None)
            stale.pop("metadata_responses_missing", None)
            stale.pop("indexed_pages_by_depth", None)
            # Reopen a saved audit that predates whole-job rule counts.
            previous = dict(next(iter(reviewed_policies.values())), id="sample-only-report")
            previous["passive_check_coverage"] = [{k: v for k, v in family.items() if k != "header_check_totals"}
                                                  for family in previous["passive_check_coverage"]]
            with sqlite3.connect(work / "test.db") as db:
                reports = []
                interrupted_row = dict(latest, id="interrupted-row", status="running", phase="crawl", error_text="", fixture_extension=True)
                db.execute("INSERT INTO crawl_reports(project_id, job_id, status, report_json) VALUES (?,?,?,?)",
                           (latest["project_id"], interrupted_row["id"], "running", json.dumps(interrupted_row)))
                historical = dict(latest, id="unlinked-report", findings_count=1, passive_check_coverage=[], audit_check_coverage=[])
                dangling = dict(historical, id="missing-finding", passive_check_coverage=[
                    {"check_id": "passive.security_headers", "responses_inspected": 1, "findings_created": 1,
                     "finding_ids": ["removed-finding"]}])
                ledger = dict(historical, id="fixture-check-ledger", findings_count=0)
                ledger["audit_check_coverage"] = [
                    {"check_id": rule, "status": status, "baseline_exchange_id": "not-for-export",
                     "insertion_point": "not-for-export", "reason": None, "probe_exchange_ids": [], "finding_ids": []}
                    for rule, status in [("active.boolean_sqli_string", s) for s in ("completed", "skipped", "incomplete", "error")]
                    + [("active.unix_path_traversal_read", "skipped"), ("future.unknown", "completed")]]
                reports.extend([damaged, misplaced, historical, dangling, previous, ledger, stale])
                db.execute("INSERT INTO node_meta(key,value) VALUES (?,?)", (key, json.dumps(reports)))
            expected_ids = {row["id"] for row in persisted + reports} - {damaged["id"], misplaced["id"]}
            expected_ids.add(interrupted_row["id"])
            for attempt in range(2):
                restored_daemon, restored_api = start_node(f"restored-daemon-{attempt}.log")
                restored = subprocess.run([str(cli), "--api-url", restored_api, "--token", token,
                    "--json", "scan-report", latest["id"]], cwd=work, text=True, capture_output=True, timeout=10,
                    env={"HOME": str(work), "SPIDERTRON_NO_AUTO_UPDATE": "1"})
                assert restored.returncode == 0, "CLI could not reopen saved report after restart"
                assert json.loads(restored.stdout) == latest
                legacy_summary = subprocess.run([str(cli), "--api-url", restored_api, "--token", token,
                    "scan-report", previous["id"]], cwd=work, text=True, capture_output=True, timeout=10, check=True)
                assert "missing_csp in retained samples" in legacy_summary.stdout
                assert "across all responses" not in legacy_summary.stdout
                def saved_evidence(report_id):
                    result = request(restored_api + "/api/projects/" + latest["project_id"] + "/quickscan/" + report_id
                                     + "/reports/export", token, {"format": "json", "redact": True})
                    summary = request(restored_api + "/api/projects/" + latest["project_id"] + "/quickscan/" + report_id
                                      + "/owasp-evidence", token)
                    assert summary == json.loads(result["content"])["owasp_evidence"]
                    return summary
                old = owasp_categories(saved_evidence(previous["id"]))
                assert all("header_observations" not in rule for rules in old.values() for rule in rules.values())
                summary = saved_evidence(ledger["id"])
                assert summary["unmapped_check_entries"] == 1 and "not-for-export" not in json.dumps(summary)
                rows = owasp_categories(summary)
                assert rows["A05"]["active.boolean_sqli_string"]["recorded_checks"] == {
                    "completed": 1, "skipped": 1, "incomplete": 1, "error": 1}
                assert rows["A01"]["active.unix_path_traversal_read"]["recorded_checks"]["completed"] == 0
                assert rows["A01"]["active.unix_path_traversal_read"]["recorded_checks"]["skipped"] == 1
                base = restored_api + "/api/projects/"
                reopened = request(base + metadata_job["project_id"] + "/quickscan/" + metadata_job["id"], token)
                assert reopened["security_metadata_samples"] == metadata_job["security_metadata_samples"]
                after = last_page["sequence_num"] - 1
                restored_page = request(base + latest["project_id"] + f"/quickscan/{wide_id}/pages/1?after={after}", token)
                assert restored_page["pages"] == [last_page] and restored_page["next_after"] is None
                try:
                    request(base + latest["project_id"] + "/quickscan/" + stale["id"] + "/pages/0", token)
                except HTTPError as exc:
                    assert exc.code == 409
                else:
                    raise AssertionError("Legacy report advertised a complete request index")
                jobs = request(base + latest["project_id"] + "/quickscan", token)
                old_branches = [j for j in jobs if j.get("operation") == "crawl" and j.get("branch_path_prefix")]
                assert old_branches
                for branch in old_branches[:2]:
                    seed = urlsplit(branch["seed_url"])
                    node = seed.scheme + "://" + seed.netloc + branch["branch_path_prefix"]
                    assert branch["id"] in {j["id"] for j in node_reports(base + latest["project_id"], token, node)}
                recovered = next(job for job in jobs if job["id"] == interrupted_row["id"])
                assert recovered["status"] == recovered["phase"] == "interrupted"
                assert recovered["error_text"] == "interrupted by node restart"
                assert {job["id"] for job in jobs} == expected_ids
                assert {job["id"]: job for job in jobs if job["id"] in reviewed_policies} == reviewed_policies
                interrupted = next(job for job in jobs if job["id"] == stale["id"])
                assert "security_metadata_samples" not in interrupted
                assert "navigation_responses_missing" not in interrupted
                assert "metadata_responses_missing" not in interrupted
                assert interrupted["phase"] == interrupted["status"] == "interrupted"
                assert interrupted["error_text"] == stale["error_text"]
                legacy = request(base + latest["project_id"] + "/quickscan/" + stale["id"] + "/reports/export",
                                 token, {"format": "json"})["scan_coverage"]
                assert legacy["status"] == "interrupted" and "navigation_responses_missing" not in legacy
                assert request(base + empty_project["id"] + "/quickscan", token) == []
                for record in (historical, dangling):
                    try:
                        request(base + latest["project_id"] + "/quickscan/" + record["id"] + "/owasp-evidence", token)
                    except HTTPError as error:
                        assert error.code == 409
                    else:
                        raise AssertionError("A damaged job produced a misleading OWASP evidence view")
                    try:
                        request(base + latest["project_id"] + "/quickscan/" + record["id"] + "/reports/export", token, {"format": "json"})
                    except HTTPError as error:
                        assert error.code == 409
                    else:
                        raise AssertionError("A scan with incomplete finding links produced an export")
                for job in reviewed_policies.values():
                    scoped = request(base + job["project_id"] + "/quickscan/" + job["id"] + "/reports/export", token, {"format": "json"})
                    assert scoped["findings_count"] == job["findings_count"]
                    assert json.loads(scoped["content"])["scan_job_id"] == job["id"]
                assert hits == before_restart, hits[len(before_restart):]
                restored_daemon.terminate()
                restored_daemon.wait(timeout=10)
            with sqlite3.connect(work / "test.db") as db:
                saved = json.loads(db.execute("SELECT value FROM node_meta WHERE key=?", (key,)).fetchone()[0])
                row_status, row_json = db.execute("SELECT status,report_json FROM crawl_reports WHERE job_id=?", (interrupted_row["id"],)).fetchone()
                assert row_status == "interrupted" and json.loads(row_json) == dict(interrupted_row, status="interrupted", phase="interrupted", error_text="interrupted by node restart")
            assert saved == reports[:-1] + [dict(stale, phase="interrupted", status="interrupted")]
            print("Across two daemon restarts, the CLI returned the original report, a stale legacy report retained its stop detail, and damaged and misplaced entries stayed out of both project views. Recovery preserved extra stored fields and sent zero target requests.")
        print("Static and browser crawls recorded two HTTP 200 pages at depth zero, one HTTP 200 at depth one, and one HTTP 403 at depth two. History opened the saved depth-two request and response.")
        print(f"Inspected the saved /mapped exchange twice. Header check created {first['findings_created']} findings then suppressed {second['findings_suppressed']} duplicates. Disclosure check recorded zero signals.")
        print("Reopened depth counts [2, 1, 1] after a passive endpoint audit and returned to its report with zero target requests.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("daemon", type=Path)
    parser.add_argument("--cli", type=Path, help="Also verify human-readable CLI crawl reports")
    parser.add_argument("--tree-viewport", nargs="?", choices=["chromium", "webkit"], const="chromium",
                        help="Exercise a 100,000-endpoint tree in the selected engine")
    args = parser.parse_args()
    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    if (not chrome and args.tree_viewport != "webkit") or not (DIST / "index.html").is_file():
        parser.error("Build ui/dist and install Chrome or Chromium before running.")
    exercise(args.daemon.resolve(), chrome, args.cli.resolve() if args.cli else None, args.tree_viewport)
