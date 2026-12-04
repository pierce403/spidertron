#!/usr/bin/env python3
"""Exercise the built Site Map UI with a local daemon, Chromium and a synthetic HTTP site."""

import argparse
import asyncio
from contextlib import ExitStack, asynccontextmanager
from functools import partial
from http.server import BaseHTTPRequestHandler, SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
from threading import Thread
import time
from urllib.request import ProxyHandler, Request, build_opener

import websockets


DIST = Path(__file__).resolve().parents[1] / "ui" / "dist"
HTTP = build_opener(ProxyHandler({}))


def request(url, token="", payload=None):
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"} if token else {}
    body = None if payload is None else json.dumps(payload).encode()
    with HTTP.open(Request(url, data=body, headers=headers), timeout=5) as response:
        return json.load(response)


def wait_for(read, description):
    until = time.monotonic() + 20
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
            raise AssertionError(f"Timed out waiting for {description}")

        nav = "document.querySelector('button[title*=\"Site Map\"]')"
        await until(f"{nav} !== null", "Site Map navigation")
        await evaluate(f"{nav}.click()")
        yield evaluate, until



async def inspect(tab, target, hits):
    async with site_map(tab) as (evaluate, until):
        await until("!!document.querySelector('input[placeholder]')", "Quickscan")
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
              input.value = name === 'Depth' ? '2' : '20'; input.dispatchEvent(new Event('input'));
            }
          }
        })()""".replace('TARGET', json.dumps(target)))
        submit = """document.querySelector('input[placeholder^="Domain or URL"]').form.querySelector('button[type=submit]')"""
        project = """document.querySelector('select[aria-label="Active Project"]')"""
        await until(f"Boolean({project}?.value) && !{submit}.disabled", "project and Quickscan button ready")
        await evaluate(f"{submit}.click()")
        await until("document.querySelector('.toolbar .pill.ok')?.textContent.trim() === 'COMPLETED'", "completed crawl")
        await evaluate("document.querySelector('.crawl-depth-report summary').click()")
        table = "Array.from(document.querySelectorAll('.crawl-depth-report tbody tr'), row => [...row.cells].map(c => Number(c.innerText)))"
        rows = await evaluate(table)
        assert rows == [[0, 2], [1, 1], [2, 1]], rows
        report = "document.querySelector('.toolbar .pill.ok')?.parentElement"
        selector = f"{report}.querySelector('select')"
        crawl_id = await evaluate(f"{selector}.options[1].value")
        before_audit = list(hits)
        refresh = "[...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'Refresh')"
        await until(f"Boolean({refresh})", "Site Map refresh")
        await evaluate(f"{refresh}.click()")
        await until(f"Boolean({refresh}) && !!document.querySelector('.tree-row')", "refreshed Site Map")
        await evaluate("[...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'Expand All').click()")
        endpoint = """document.querySelector('.tree-label[title$="/mapped"]')"""
        await until(f"Boolean({endpoint})", "saved endpoint")
        await evaluate(f"{endpoint}.closest('.tree-row').dispatchEvent(new MouseEvent('contextmenu', {{bubbles:true, cancelable:true}}))")
        await evaluate("[...document.querySelectorAll('[role=menuitem]')].find(item => item.textContent.trim() === 'Audit passive').click()")
        await until(f"{report}?.innerText.includes('selected passive audit')", "completed endpoint audit")
        assert not await evaluate("Boolean(document.querySelector('.crawl-depth-report'))")
        await evaluate(f"(() => {{ const select = {selector}; select.value = {json.dumps(crawl_id)}; "
                       "select.dispatchEvent(new Event('change')); })()")
        await until("Boolean(document.querySelector('.crawl-depth-report summary'))", "saved crawl report")
        await evaluate("document.querySelector('.crawl-depth-report summary').click()")
        assert await evaluate(table) == rows
        await evaluate(f"(() => {{ const select = {selector}; select.value = ''; "
                       "select.dispatchEvent(new Event('change')); })()")
        await until(f"{report}?.innerText.includes('selected passive audit')", "follow latest report")
        assert hits == before_audit


def exercise(binary, chrome):
    hits = []

    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            pages = {"/": b"home", "/sitemap.xml": b"<urlset><url><loc>/mapped</loc></url></urlset>",
                     "/mapped": b'<a href="/child">child</a>', "/child": b'<a href="/grandchild">grandchild</a>',
                     "/grandchild": b'<a href="/too-deep">beyond</a>'}
            body = pages.get(self.path, b"missing")
            self.send_response(200 if self.path in pages else 404)
            self.send_header("Content-Type", "application/xml" if self.path == "/sitemap.xml" else "text/html")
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
        logfile = work / "daemon.log"
        log = stack.enter_context(logfile.open("wb"))
        daemon = stack.enter_context(subprocess.Popen(
            [str(binary), "--db", str(work / "test.db"), "--no-auto-update",
             "--api-addr", "127.0.0.1:0", "--proxy-addr", "127.0.0.1:0"],
            cwd=work, env={"SPIDERTRON_TOKEN": token}, stdout=log, stderr=log))
        stack.callback(daemon.kill)
        api = wait_for(lambda: re.search(rb"api=(http://127\.0\.0\.1:\d+), proxy=", logfile.read_bytes()),
                       "daemon API").group(1).decode()
        project = api + "/api/projects/" + request(api + "/api/projects", token)["active_project_id"]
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

        asyncio.run(inspect(tab, target, hits))
        jobs = request(project + "/quickscan", token)
        assert len(jobs) == 2
        crawl = next(job for job in jobs if job["operation"] == "crawl")
        audit = next(job for job in jobs if job["operation"] == "selected_audit")
        assert crawl["pages_by_depth"] == [2, 1, 1] and crawl["mode"] == "crawl"
        assert audit["passive_responses_submitted"] == 1 and audit["audit_requests_sent"] == 0
        assert "/too-deep" not in hits and {"/sitemap.xml", "/mapped", "/child", "/grandchild"} <= set(hits)
        print("Reopened depth counts [2, 1, 1] after a passive endpoint audit and returned to its report with zero target requests.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("daemon", type=Path)
    args = parser.parse_args()
    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    if not chrome or not (DIST / "index.html").is_file():
        parser.error("Build ui/dist and install Chrome or Chromium before running.")
    exercise(args.daemon.resolve(), chrome)
