#!/usr/bin/env python3
"""Drive the desktop app's embedded browser against loopback targets.

Usage: xvfb-run -a python3 tools/test-embedded-browser.py /path/to/spidertron-desktop [--screenshot out.png]

Starts an HTTP target and an HTTPS target with a self-signed certificate on
loopback, launches the desktop app with `--browser <http target>` twice on one
profile, and checks that:

- the page, its fetch, its cookie, its WebSocket and the HTTPS page all reach the
  targets and are recorded by the node (History plus WebSocket frames);
- a page in the browser cannot call a Spidertron desktop command;
- the cookie set in the first run is sent on the first request of the second run.

No external host is contacted. Needs Linux with WebKitGTK, a display (Xvfb is
enough) and openssl.
"""
import asyncio, base64, hashlib, json, os, re, shutil, ssl, subprocess, sys, tempfile, time
import urllib.request

TOKEN = "embedded-browser-test"
PAGE = """<!doctype html><title>Spidertron browser fixture</title>
<h1 id=h>fixture</h1><a href="/second">second</a>
<script>
(async () => {
  const report = (name, value) => fetch('/report?' + name + '=' + encodeURIComponent(value));
  await fetch('/api/whoami');
  let ipc = 'no-ipc-object';
  try {
    if (window.__TAURI_INTERNALS__ && window.__TAURI_INTERNALS__.invoke) {
      const info = await window.__TAURI_INTERNALS__.invoke('get_node_connection');
      ipc = 'ALLOWED ' + JSON.stringify(info);
    }
  } catch (e) { ipc = 'denied'; }
  await report('ipc', ipc);
  const ws = new WebSocket('ws://' + location.host + '/ws');
  ws.onopen = () => ws.send('hello from page');
  ws.onmessage = async (m) => { await report('ws', m.data); location.href = 'HTTPS_URL'; };
  ws.onerror = () => report('ws', 'ERROR');
})();
</script>"""


class Target:
    def __init__(self):
        self.requests = []  # (scheme, request line, headers dict)
        self.ws_messages = []
        self.https_url = ""

    async def handle(self, scheme, reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except Exception:
            writer.close()
            return
        lines = head.decode("latin-1").split("\r\n")
        headers = {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:] if ":" in l)}
        self.requests.append((scheme, lines[0], headers))
        path = lines[0].split(" ")[1]
        if path == "/ws" and "sec-websocket-key" in headers:
            accept = base64.b64encode(hashlib.sha1(
                (headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            writer.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                          f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())
            await writer.drain()
            b0, b1 = await reader.readexactly(2)
            length = b1 & 0x7F
            mask = await reader.readexactly(4)
            data = bytes(c ^ mask[i % 4] for i, c in enumerate(await reader.readexactly(length)))
            self.ws_messages.append(data.decode())
            reply = b"echo:" + data
            writer.write(bytes([0x81, len(reply)]) + reply)
            await writer.drain()
            await asyncio.sleep(0.5)
            writer.close()
            return
        extra = ""
        if path == "/":
            body, ctype = PAGE.replace("HTTPS_URL", self.https_url), "text/html"
            if "cookie" not in headers:
                extra = "Set-Cookie: sid=fixture-session; Path=/; Max-Age=3600\r\n"
        elif path == "/secure":
            body, ctype = "<!doctype html><title>secure fixture</title><script>fetch('/secure-loaded')</script>", "text/html"
        else:
            body, ctype = "ok", "text/plain"
        writer.write((f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n"
                      f"{extra}Connection: close\r\n\r\n{body}").encode())
        await writer.drain()
        writer.close()

    def saw(self, scheme, path_prefix):
        return [r for r in self.requests if r[0] == scheme and r[1].split(" ")[1].startswith(path_prefix)]


def api(base, path):
    req = urllib.request.Request(base + path, headers={"Authorization": f"Bearer {TOKEN}"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


async def until(check, what, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        await asyncio.sleep(0.25)
    raise AssertionError(f"timed out waiting for {what}")


async def launch(desktop, home, url, log_path):
    env = dict(os.environ, HOME=home, XDG_DATA_HOME=os.path.join(home, "data"),
               XDG_CONFIG_HOME=os.path.join(home, "config"), XDG_CACHE_HOME=os.path.join(home, "cache"),
               SPIDERTRON_DB=os.path.join(home, "browser-test.db"), SPIDERTRON_TOKEN=TOKEN,
               GDK_BACKEND="x11", WEBKIT_DISABLE_DMABUF_RENDERER="1", RUST_LOG="info")
    env.pop("WAYLAND_DISPLAY", None)
    env.pop("DBUS_SESSION_BUS_ADDRESS", None)
    log = open(log_path, "w")
    proc = subprocess.Popen([desktop, "--no-auto-update", "--browser", url], env=env, stdout=log, stderr=subprocess.STDOUT)

    def ready():
        assert proc.poll() is None, open(log_path).read()[-3000:]
        text = open(log_path).read()
        api_url = re.search(r"api=(http://[0-9.:]+)", text)
        return api_url.group(1) if api_url and "opened embedded browser" in text else None
    return proc, await until(ready, "desktop IPC and browser window", 90)


async def main():
    desktop = os.path.abspath(sys.argv[1])
    shot = sys.argv[sys.argv.index("--screenshot") + 1] if "--screenshot" in sys.argv else None
    work = tempfile.mkdtemp(prefix="spt-browser-")
    target = Target()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-keyout", f"{work}/key.pem", "-out", f"{work}/cert.pem"], check=True, capture_output=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(f"{work}/cert.pem", f"{work}/key.pem")
    http = await asyncio.start_server(lambda r, w: target.handle("http", r, w), "127.0.0.1", 0)
    https = await asyncio.start_server(lambda r, w: target.handle("https", r, w), "127.0.0.1", 0, ssl=tls)
    http_port = http.sockets[0].getsockname()[1]
    target.https_url = f"https://localhost:{https.sockets[0].getsockname()[1]}/secure"
    url = f"http://127.0.0.1:{http_port}/"
    proc = None
    try:
        proc, base = await launch(desktop, work, url, f"{work}/run1.log")
        await until(lambda: target.saw("https", "/secure-loaded"), "HTTPS page through the intercepting proxy")
        if shot:
            subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-f", "x11grab", "-i", os.environ["DISPLAY"],
                            "-frames:v", "1", shot], check=False)

        first = target.saw("http", "/")[0]
        assert "cookie" not in first[2], first
        whoami = target.saw("http", "/api/whoami")
        assert whoami and "sid=fixture-session" in whoami[0][2].get("cookie", ""), whoami
        ipc = [r[1] for r in target.saw("http", "/report?ipc=")]
        assert ipc and ("ipc=denied" in ipc[0] or "ipc=no-ipc-object" in ipc[0]), f"page reached a desktop command: {ipc}"
        print("page IPC attempt:", ipc[0].split(" ")[1])
        assert TOKEN not in json.dumps(target.requests), "the control token reached the target"
        assert target.ws_messages == ["hello from page"], target.ws_messages
        assert any("ws=echo%3Ahello%20from%20page" in r[1] for r in target.saw("http", "/report?ws=")), target.requests

        pid = api(base, "/api/projects")["active_project_id"]
        rows = api(base, f"/api/projects/{pid}/exchanges?limit=200")
        seen = {(r["scheme"], r["path"].split("?")[0]) for r in rows}
        for expected in [("http", "/"), ("http", "/api/whoami"), ("http", "/report"), ("http", "/ws"),
                         ("https", "/secure"), ("https", "/secure-loaded")]:
            assert expected in seen, f"{expected} missing from History: {sorted(seen)}"
        assert {r["source"] for r in rows} == {"proxy"}, {r["source"] for r in rows}
        ws_rows = [r for r in rows if r["is_websocket"]]
        assert len(ws_rows) == 1 and ws_rows[0]["status_code"] == 101, ws_rows
        frames = api(base, f"/api/projects/{pid}/exchanges/{ws_rows[0]['id']}/ws-frames")
        texts = [f["payload_text"] for f in frames]
        assert "hello from page" in texts and "echo:hello from page" in texts, texts

        proc.terminate(); proc.wait(15)
        before = len(target.requests)
        proc, base = await launch(desktop, work, url, f"{work}/run2.log")
        await until(lambda: len(target.saw("http", "/")) and len(target.requests) > before, "second run")
        again = [r for r in target.requests[before:] if r[1].split(" ")[1] == "/"][0]
        assert "sid=fixture-session" in again[2].get("cookie", ""), f"profile did not keep the session cookie: {again}"
        print(f"ok: {len(rows)} exchanges in History, {len(frames)} WebSocket frames, cookie kept across restart, IPC denied")
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try: proc.wait(15)
            except subprocess.TimeoutExpired: proc.kill()
        http.close(); https.close()
        if "--keep" in sys.argv:
            print("kept", work)
        else:
            shutil.rmtree(work, ignore_errors=True)


asyncio.run(main())
