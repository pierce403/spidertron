//! Interactive browser sessions (R2) and their WebAuthn virtual authenticators (C2).
//!
//! Each test runs an in-process node on random loopback ports and a synthetic target started
//! by the test; Chrome runs headless from a disposable profile behind the node's deny-all
//! proxy gate. Nothing reaches the operator's own node, browser profile or the network. When
//! no Chrome executable is installed, the Chrome parts print why and return.

use serde_json::{json, Value};
use spidertron_core::http::{decoded_body_view, find_header_end, parse_raw_response};
use spidertron_node::{NodeConfig, RunningNode};
use spidertron_proxy::wire::read_raw_http_response;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ROOT: &str = "browser-root-token";

/// Runs a test body on a multi-thread runtime with 8 MiB worker stacks: the node's request
/// futures are large, and Windows gives the test thread only 1 MiB.
fn run<F: std::future::Future<Output = ()> + Send + 'static>(body: F) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_stack_size(8 * 1024 * 1024)
        .enable_all()
        .build()
        .unwrap();
    let outcome = rt.block_on(async move { tokio::time::timeout(Duration::from_secs(240), tokio::spawn(body)).await });
    match outcome {
        Ok(joined) => joined.unwrap(),
        Err(_) => {
            // Do not wait for a stuck task while dropping the runtime.
            rt.shutdown_background();
            panic!("browser session test did not finish within 240 s");
        }
    }
}

fn chrome_available() -> bool {
    if let Some(path) = std::env::var_os("SPIDERTRON_CHROME") {
        return std::path::PathBuf::from(path).is_file();
    }
    let names: &[&str] = if cfg!(windows) { &["chrome.exe", "chromium.exe"] }
        else { &["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"] };
    let in_path = std::env::var_os("PATH").is_some_and(|path|
        std::env::split_paths(&path).any(|dir| names.iter().any(|name| dir.join(name).is_file())));
    let known: &[&str] = if cfg!(target_os = "macos") {
        &["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
    } else if cfg!(windows) {
        &["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
          "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe"]
    } else { &[] };
    in_path || known.iter().any(|path| std::path::Path::new(path).is_file())
}

async fn http_call(addr: SocketAddr, method: &str, path: &str, token: Option<&str>, body: Option<&str>) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    match body {
        Some(b) => req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}", b.len())),
        None => req.push_str("\r\n"),
    }
    s.write_all(req.as_bytes()).await.unwrap();
    let mut leftover = Vec::new();
    let raw = read_raw_http_response(&mut s, &mut leftover, method).await.unwrap();
    let parsed = parse_raw_response(&raw).unwrap();
    let off = find_header_end(&raw).map(|(_, o, _)| o).unwrap_or(raw.len());
    (parsed.status_code, String::from_utf8_lossy(&decoded_body_view(&raw, &parsed.headers, off)).to_string())
}

/// Calls the API and returns status plus parsed JSON.
async fn call(addr: SocketAddr, method: &str, path: &str, token: &str, body: Option<Value>) -> (u16, Value) {
    let body = body.map(|b| b.to_string());
    let (code, text) = http_call(addr, method, path, Some(token), body.as_deref()).await;
    (code, serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

async fn ok(addr: SocketAddr, method: &str, path: &str, token: &str, body: Option<Value>) -> Value {
    let (code, value) = call(addr, method, path, token, body).await;
    assert_eq!(code, 200, "{method} {path}: {value}");
    value
}

async fn start_node() -> RunningNode {
    RunningNode::start(NodeConfig {
        api_addr: "127.0.0.1:0".into(),
        proxy_addr: "127.0.0.1:0".into(),
        db_path: None,
        database_url: None,
        auth_token: Some(ROOT.into()),
        upstream_proxy: None,
        default_project_name: "browser".into(),
        no_auto_update: true,
        discovery: None,
    })
    .await
    .unwrap()
}

async fn active_project(addr: SocketAddr) -> String {
    ok(addr, "GET", "/api/status", ROOT, None).await["active_project_id"].as_str().unwrap().to_string()
}

async fn mint_agent(addr: SocketAddr, name: &str, projects: &[&str]) -> String {
    let made = ok(addr, "POST", "/api/agents", ROOT, Some(json!({"name": name, "role": "request_gen", "projects": projects}))).await;
    made["token"].as_str().unwrap().to_string()
}

async fn include_scope(addr: SocketAddr, pid: &str, port: u16) {
    ok(addr, "POST", &format!("/api/projects/{pid}/scope"), ROOT,
        Some(json!({"rule_type": "include", "scheme": "http", "host_pattern": "localhost", "port": port, "enabled": true}))).await;
}

fn process_running(pid: u64) -> bool {
    if cfg!(target_os = "linux") {
        return match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat.rsplit(')').next().and_then(|r| r.split_whitespace().next()) != Some("Z"),
            Err(_) => false,
        };
    }
    if cfg!(windows) {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .output();
        return out.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains(&format!("\"{pid}\"")));
    }
    // macOS and other Unix: `ps` prints nothing for a missing pid and `Z` for a zombie.
    let out = std::process::Command::new("ps").args(["-o", "stat=", "-p", &pid.to_string()]).output();
    out.is_ok_and(|o| { let st = String::from_utf8_lossy(&o.stdout); let st = st.trim(); !st.is_empty() && !st.starts_with('Z') })
}

/// The first `[ref=eN]` on a snapshot line containing `needle`.
fn ref_for(snapshot: &Value, needle: &str) -> String {
    let text = snapshot["tree"]["text"].as_str().unwrap();
    let line = text.lines().find(|l| l.contains(needle)).unwrap_or_else(|| panic!("no `{needle}` in snapshot:\n{text}"));
    let start = line.find("[ref=").unwrap() + 5;
    line[start..].split(']').next().unwrap().to_string()
}

type Hits = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;

#[derive(Default)]
struct RpState {
    challenge: Option<Vec<u8>>,
    credential: Option<(Vec<u8>, Vec<u8>)>,
    verified: bool,
}

const SPA: &str = r#"<!doctype html><html><head><title>Synthetic SPA</title></head><body><div id="app"></div><script>
const app = document.getElementById('app');
const h = document.createElement('h1'); h.textContent = 'Synthetic ' + 'Console'; app.append(h);
const label = document.createElement('label'); label.textContent = 'Message'; label.htmlFor = 'msg'; app.append(label);
const input = document.createElement('input'); input.id = 'msg'; app.append(input);
const send = document.createElement('button'); send.textContent = 'Send'; app.append(send);
const leak = document.createElement('button'); leak.textContent = 'Leak'; app.append(leak);
const warn = document.createElement('button'); warn.textContent = 'Alert'; app.append(warn);
const out = document.createElement('p'); out.id = 'result'; app.append(out);
send.addEventListener('click', async () => {
  const r = await fetch('/api/echo', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({message: input.value})});
  const data = await r.json();
  out.textContent = 'Echo: ' + data.echo;
});
leak.addEventListener('click', () => {
  fetch(window.OTHER_ORIGIN + '/collect').then(() => console.log('leak sent'), () => console.log('leak refused'));
});
warn.addEventListener('click', () => { alert('synthetic dialog'); out.textContent = 'after dialog'; });
</script></body></html>"#;

const SINK: &str = r#"<!doctype html><html><head><title>Sink</title></head><body><div id="out"></div><script>
document.getElementById('out').innerHTML = decodeURIComponent(location.hash.slice(1));
</script></body></html>"#;

const RP: &str = r#"<!doctype html><html><head><title>Synthetic RP</title></head><body>
<button id="register">Register passkey</button><button id="login">Sign in with passkey</button><p id="status">idle</p><script>
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const status = (t) => { document.getElementById('status').textContent = t; };
async function post(path, body) {
  const r = await fetch(path, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  return r.text();
}
document.getElementById('register').addEventListener('click', async () => {
  try {
    const ch = await (await fetch('/webauthn/challenge')).text();
    const cred = await navigator.credentials.create({publicKey: {challenge: unb64u(ch), rp: {id: 'localhost', name: 'Synthetic RP'},
      user: {id: new Uint8Array([7, 7, 7, 7]), name: 'tester', displayName: 'Tester'}, pubKeyCredParams: [{type: 'public-key', alg: -7}],
      authenticatorSelection: {residentKey: 'required', userVerification: 'required'}, attestation: 'none'}});
    status('Registration ' + await post('/webauthn/register', {id: cred.id, clientDataJSON: b64u(cred.response.clientDataJSON),
      attestationObject: b64u(cred.response.attestationObject)}));
  } catch (e) { status('Registration error ' + e.name); }
});
document.getElementById('login').addEventListener('click', async () => {
  try {
    const ch = await (await fetch('/webauthn/challenge')).text();
    const a = await navigator.credentials.get({publicKey: {challenge: unb64u(ch), rpId: 'localhost', userVerification: 'required'}});
    status('Assertion ' + await post('/webauthn/verify', {id: a.id, clientDataJSON: b64u(a.response.clientDataJSON),
      authenticatorData: b64u(a.response.authenticatorData), signature: b64u(a.response.signature)}));
  } catch (e) { status('Assertion error ' + e.name); }
});
</script></body></html>"#;

fn response(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    out.extend_from_slice(body);
    out
}

fn rp_route(rp: &Mutex<RpState>, origin: &str, path: &str, body: &[u8]) -> Vec<u8> {
    use spidertron_core::webauthn::*;
    let text = |t: &str| response("200 OK", "text/plain", t.as_bytes());
    match path {
        "/webauthn/challenge" => {
            let challenge = random_bytes(32).unwrap();
            let encoded = b64url(&challenge);
            rp.lock().unwrap().challenge = Some(challenge);
            text(&encoded)
        }
        "/webauthn/register" | "/webauthn/verify" => {
            let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let field = |k: &str| decode_b64_any(req[k].as_str().unwrap_or("")).unwrap_or_default();
            let cdj_raw = field("clientDataJSON");
            let cdj: Value = serde_json::from_slice(&cdj_raw).unwrap_or(Value::Null);
            let mut state = rp.lock().unwrap();
            let expected_type = if path.ends_with("register") { "webauthn.create" } else { "webauthn.get" };
            let challenge_ok = state.challenge.as_ref().is_some_and(|c| cdj["challenge"].as_str() == Some(b64url(c).as_str()));
            if cdj["type"] != expected_type || !challenge_ok || cdj["origin"] != origin {
                return text("rejected: client data");
            }
            state.challenge = None;
            if path.ends_with("register") {
                let Ok((fmt, auth, _)) = parse_attestation_object(&field("attestationObject")) else { return text("rejected: attestation") };
                let Some((x, y)) = auth.credential_public_key_xy else { return text("rejected: key") };
                if fmt != "none" || auth.rp_id_hash != rp_id_hash("localhost") || !auth.user_present {
                    return text("rejected: authenticator data");
                }
                let mut point = vec![4u8];
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                state.credential = Some((auth.credential_id.unwrap_or_default(), point));
                text("accepted")
            } else {
                let auth_data = field("authenticatorData");
                let Some((cred_id, point)) = state.credential.clone() else { return text("rejected: unknown credential") };
                let Ok(auth) = parse_authenticator_data(&auth_data) else { return text("rejected: authenticator data") };
                if field("id") != cred_id || auth.rp_id_hash != rp_id_hash("localhost") || !auth.user_present {
                    return text("rejected: credential");
                }
                if verify_es256(&point, &assertion_signed_data(&auth_data, &cdj_raw), &field("signature")) {
                    state.verified = true;
                    text("verified")
                } else {
                    text("rejected: signature")
                }
            }
        }
        _ => response("404 Not Found", "text/plain", b"missing"),
    }
}

/// A synthetic application on `localhost`. Records every request (method, target, body).
async fn spawn_target(other_port: u16) -> (u16, Hits, Arc<Mutex<RpState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits: Hits = Arc::new(Mutex::new(Vec::new()));
    let rp = Arc::new(Mutex::new(RpState::default()));
    let (log, rp_state) = (Arc::clone(&hits), Arc::clone(&rp));
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            let (log, rp_state) = (Arc::clone(&log), Arc::clone(&rp_state));
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let head_end = loop {
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break i + 4; }
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let length = head.lines().find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok()).flatten()
                }).unwrap_or(0);
                while buf.len() < head_end + length {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = buf[head_end..].to_vec();
                let mut first = head.lines().next().unwrap_or_default().split(' ');
                let method = first.next().unwrap_or_default().to_string();
                let target = first.next().unwrap_or_default().to_string();
                log.lock().unwrap().push((method.clone(), target.clone(), body.clone()));
                let path = target.split('?').next().unwrap_or_default();
                let origin = format!("http://localhost:{port}");
                let reply = match path {
                    "/" => response("200 OK", "text/html", SPA.replace("window.OTHER_ORIGIN", &format!("'http://localhost:{other_port}'")).as_bytes()),
                    "/sink" => response("200 OK", "text/html", SINK.as_bytes()),
                    "/rp" => response("200 OK", "text/html", RP.as_bytes()),
                    "/many" => response("200 OK", "text/html",
                        b"<!doctype html><title>Many</title><img src=/a1.png><img src=/a2.png><img src=/a3.png><img src=/a4.png><img src=/a5.png>"),
                    "/api/echo" => {
                        let msg: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        response("200 OK", "application/json", json!({"echo": msg["message"]}).to_string().as_bytes())
                    }
                    p if p.starts_with("/webauthn/") => rp_route(&rp_state, &origin, p, &body),
                    _ => response("404 Not Found", "text/plain", b"missing"),
                };
                let _ = sock.write_all(&reply).await;
                let _ = sock.flush().await;
            });
        }
    });
    (port, hits, rp)
}

/// A listener that only counts connections; it must never see any.
async fn spawn_counter() -> (u16, Arc<Mutex<usize>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(Mutex::new(0usize));
    let c = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            *c.lock().unwrap() += 1;
            let _ = sock.write_all(&response("200 OK", "text/plain", b"x")).await;
        }
    });
    (port, count)
}

async fn exchange_rows(addr: SocketAddr, pid: &str) -> Vec<Value> {
    ok(addr, "GET", &format!("/api/projects/{pid}/exchanges?limit=500"), ROOT, None).await.as_array().unwrap().clone()
}

async fn wait_for_text(addr: SocketAddr, base: &str, token: &str, needle: &str) -> Value {
    for _ in 0..100 {
        let snap = ok(addr, "POST", &format!("{base}/snapshot"), token, Some(json!({}))).await;
        if snap["tree"]["text"].as_str().unwrap_or("").contains(needle) {
            return snap;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let snap = ok(addr, "POST", &format!("{base}/snapshot"), token, Some(json!({}))).await;
    panic!("`{needle}` never appeared:\n{}", snap["tree"]["text"].as_str().unwrap_or(""));
}

#[test]
fn browser_session_routes_check_roles_without_chrome() {
    run(async {
        let node = start_node().await;
        let api = node.api_addr;
        let pid = active_project(api).await;
        let read_only = ok(api, "POST", "/api/tokens", ROOT, Some(json!({"principal": "viewer", "role": "read_only", "project_ids": [pid]}))).await;
        let viewer = read_only["token"].as_str().unwrap().to_string();
        let base = format!("/api/projects/{pid}/browser/sessions");
        let (code, listed) = call(api, "GET", &base, &viewer, None).await;
        assert_eq!(code, 200, "{listed}");
        assert_eq!(listed["sessions"], json!([]));
        assert_eq!(listed["max_sessions"], 4);
        let (code, refused) = call(api, "POST", &base, &viewer, Some(json!({}))).await;
        assert_eq!(code, 403, "{refused}");
        let (code, missing) = call(api, "POST", &format!("{base}/nope/snapshot"), ROOT, Some(json!({}))).await;
        assert_eq!(code, 404, "{missing}");
        let (code, missing) = call(api, "GET", &format!("{base}/nope"), &viewer, None).await;
        assert_eq!(code, 404, "{missing}");
        node.shutdown();
    });
}

#[test]
fn browser_session_drives_synthetic_spa_through_project_gates() {
    if !chrome_available() {
        eprintln!("skipping browser session test: no Chrome or Chromium executable found");
        return;
    }
    run(async {
        let node = start_node().await;
        let api = node.api_addr;
        let pid = active_project(api).await;
        let (other_port, other_hits) = spawn_counter().await;
        let (port, hits, _) = spawn_target(other_port).await;
        include_scope(api, &pid, port).await;
        let agent = mint_agent(api, "spa-agent", &[&pid]).await;
        let base = format!("/api/projects/{pid}/browser/sessions");

        // Creating a session needs an existing project and a valid URL in Include scope.
        let (code, refused) = call(api, "POST", &base, &agent, Some(json!({"start_url": format!("http://localhost:{other_port}/")}))).await;
        assert_eq!(code, 200, "{refused}");
        assert_eq!(refused["navigation_error"]["code"], "out_of_scope", "{refused}");
        let sid0 = refused["session"]["id"].as_str().unwrap().to_string();
        ok(api, "DELETE", &format!("{base}/{sid0}"), &agent, None).await;
        assert_eq!(*other_hits.lock().unwrap(), 0);

        let created = ok(api, "POST", &base, &agent, Some(json!({"name": "spa", "start_url": format!("http://localhost:{port}/")}))).await;
        assert!(created.get("navigation_error").is_none(), "{created}");
        let sid = created["session"]["id"].as_str().unwrap().to_string();
        let chrome_pid = created["session"]["chrome_pid"].as_u64().unwrap();
        let profile_dir = std::path::PathBuf::from(created["session"]["profile_dir"].as_str().unwrap());
        assert!(process_running(chrome_pid) && profile_dir.is_dir());
        assert_eq!(created["session"]["owner"]["actor_name"], "spa-agent");
        let s = format!("{base}/{sid}");

        // The client-rendered heading and form appear in the snapshot with stable refs.
        let snap = wait_for_text(api, &s, &agent, "Synthetic Console").await;
        let text = snap["tree"]["text"].as_str().unwrap();
        assert!(text.contains("heading \"Synthetic Console\""), "{text}");
        let field = ref_for(&snap, "textbox \"Message\"");
        let send = ref_for(&snap, "button \"Send\"");

        // Fill and click: the page's fetch goes through the project and is attributed.
        let filled = ok(api, "POST", &format!("{s}/fill"), &agent, Some(json!({"ref": field, "value": "hello-browser"}))).await;
        assert!(filled["requests"].as_array().unwrap().is_empty());
        let clicked = ok(api, "POST", &format!("{s}/click"), &agent, Some(json!({"ref": send}))).await;
        let click_action = clicked["action_id"].as_str().unwrap().to_string();
        assert_eq!(clicked["method"], "mouse", "{clicked}");
        // The click's result lists the request its handler sent.
        assert!(clicked["requests"].as_array().unwrap().iter().any(|r| r["url"].as_str().unwrap().ends_with("/api/echo") && r["status"] == "sent"), "{clicked}");
        ok(api, "POST", &format!("{s}/wait"), &agent, Some(json!({"selector": "#result", "state": "visible", "network_idle": true}))).await;
        wait_for_text(api, &s, &agent, "Echo: hello-browser").await;
        let echo = hits.lock().unwrap().iter().find(|(m, t, _)| m == "POST" && t == "/api/echo").cloned().expect("echo POST reached target");
        assert_eq!(echo.2, br#"{"message":"hello-browser"}"#);
        let network = ok(api, "GET", &format!("{s}/network"), &agent, None).await;
        let entry = network["entries"].as_array().unwrap().iter().find(|e| e["url"].as_str().unwrap().ends_with("/api/echo")).cloned().expect("echo in network list");
        assert_eq!(entry["status"], "sent");
        assert_eq!(entry["method"], "POST");
        assert_eq!(entry["action_id"], click_action.as_str());
        let row = exchange_rows(api, &pid).await.into_iter().find(|r| r["path"] == "/api/echo").expect("echo exchange");
        assert_eq!(Some(row["id"].as_str().unwrap()), entry["exchange_id"].as_str());
        assert_eq!(row["source"], "browser", "{row}");
        assert_eq!(row["actor_name"], "spa-agent", "{row}");
        assert_eq!(row["actor_kind"], "agent", "{row}");
        assert_eq!(row["attribution_basis"], "agent_token", "{row}");
        let transforms: Vec<&str> = row["transforms"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
        assert!(transforms.contains(&format!("browser.action:{click_action}").as_str()), "{row}");
        assert!(transforms.contains(&format!("browser.session:{sid}").as_str()), "{row}");

        // A request to another loopback port is refused before any traffic and listed.
        let snap = ok(api, "POST", &format!("{s}/snapshot"), &agent, Some(json!({}))).await;
        ok(api, "POST", &format!("{s}/click"), &agent, Some(json!({"ref": ref_for(&snap, "button \"Leak\"")}))).await;
        let mut blocked = None;
        for _ in 0..50 {
            let network = ok(api, "GET", &format!("{s}/network"), &agent, None).await;
            blocked = network["entries"].as_array().unwrap().iter().find(|e| e["url"].as_str().unwrap().contains(&format!(":{other_port}/"))).cloned();
            if blocked.is_some() { break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let blocked = blocked.expect("blocked request listed");
        assert_eq!(blocked["status"], "blocked", "{blocked}");
        assert_eq!(blocked["reason"], "out_of_scope", "{blocked}");
        assert!(blocked.get("exchange_id").is_none());
        assert_eq!(*other_hits.lock().unwrap(), 0, "out-of-scope listener must see no connection");
        let summary = ok(api, "GET", &s, &agent, None).await;
        assert!(summary["requests_blocked"].as_u64().unwrap() >= 1);
        assert!(summary["blocked_by_reason"]["out_of_scope"].as_u64().unwrap() >= 1);

        // A dialog blocks the page; it is listed, page actions wait for it, and it can be dismissed.
        let snap = ok(api, "POST", &format!("{s}/snapshot"), &agent, Some(json!({}))).await;
        let alerted = ok(api, "POST", &format!("{s}/click"), &agent, Some(json!({"ref": ref_for(&snap, "button \"Alert\"")}))).await;
        assert_eq!(alerted["dialog"]["kind"], "alert", "{alerted}");
        assert_eq!(alerted["dialog"]["message"], "synthetic dialog");
        let (code, busy) = call(api, "POST", &format!("{s}/snapshot"), &agent, Some(json!({}))).await;
        assert_eq!(code, 409, "{busy}");
        assert_eq!(busy["code"], "dialog_open");
        let dialogs = ok(api, "GET", &format!("{s}/dialogs"), &agent, None).await;
        assert_eq!(dialogs["pending"]["kind"], "alert");
        ok(api, "POST", &format!("{s}/dialog"), &agent, Some(json!({"action": "dismiss"}))).await;
        let dialogs = ok(api, "GET", &format!("{s}/dialogs"), &agent, None).await;
        assert!(dialogs["pending"].is_null());
        assert_eq!(dialogs["dialogs"][0]["outcome"], "dismissed");
        wait_for_text(api, &s, &agent, "after dialog").await;

        // localStorage set and get.
        ok(api, "POST", &format!("{s}/storage"), &agent, Some(json!({"op": "set", "key": "k1", "value": "v1"}))).await;
        let got = ok(api, "POST", &format!("{s}/storage"), &agent, Some(json!({"op": "get", "key": "k1"}))).await;
        assert_eq!(got["result"]["value"], "v1", "{got}");
        assert_eq!(got["result"]["origin"], format!("http://localhost:{port}"));

        // Cookies set through the session reach in-scope requests.
        ok(api, "POST", &format!("{s}/cookies"), &agent, Some(json!({"op": "set", "cookie": {"name": "sid", "value": "c1", "url": format!("http://localhost:{port}/")}}))).await;
        let cookies = ok(api, "POST", &format!("{s}/cookies"), &agent, Some(json!({"op": "get", "urls": [format!("http://localhost:{port}/")]}))).await;
        assert!(cookies["cookies"].as_array().unwrap().iter().any(|c| c["name"] == "sid" && c["value"] == "c1"), "{cookies}");

        // Script execution is opt-in at session creation.
        let (code, refused) = call(api, "POST", &format!("{s}/eval"), &agent, Some(json!({"expression": "1+1"}))).await;
        assert_eq!(code, 403, "{refused}");
        assert_eq!(refused["code"], "script_not_allowed");

        // A synthetic DOM sink: markup from the URL fragment runs, seen via console and snapshot.
        let marker = format!("m{}", std::process::id());
        let payload = format!("<img src=x onerror=\"console.log('sink-'+'{marker}');var p=document.createElement('p');p.textContent='executed-'+'{marker}';document.body.append(p)\">");
        let encoded: String = payload.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
        ok(api, "POST", &format!("{s}/navigate"), &agent, Some(json!({"url": format!("http://localhost:{port}/sink#{encoded}")}))).await;
        wait_for_text(api, &s, &agent, &format!("executed-{marker}")).await;
        let console = ok(api, "GET", &format!("{s}/console"), &agent, None).await;
        assert!(console["entries"].as_array().unwrap().iter().any(|c| c["text"] == format!("sink-{marker}")), "{console}");

        // Screenshot is a PNG and is cached for read-only viewers.
        let shot = ok(api, "POST", &format!("{s}/screenshot"), &agent, Some(json!({}))).await;
        let png = spidertron_core::webauthn::decode_b64_any(shot["png_base64"].as_str().unwrap()).unwrap();
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n") && png.len() > 100);
        let viewer = ok(api, "POST", "/api/tokens", ROOT, Some(json!({"principal": "viewer", "role": "read_only", "project_ids": [pid]}))).await["token"].as_str().unwrap().to_string();
        let cached = ok(api, "GET", &format!("{s}/screenshot"), &viewer, None).await;
        assert_eq!(cached["png_base64"], shot["png_base64"]);
        let (code, _) = call(api, "POST", &format!("{s}/snapshot"), &viewer, Some(json!({}))).await;
        assert_eq!(code, 403, "read-only tokens cannot read live page state");
        ok(api, "GET", &format!("{s}/network"), &viewer, None).await;

        // Another request_gen credential cannot drive this session; one bound to another
        // project cannot reach it at all.
        let peer = mint_agent(api, "peer-agent", &[&pid]).await;
        let (code, refused) = call(api, "POST", &format!("{s}/snapshot"), &peer, Some(json!({}))).await;
        assert_eq!(code, 403, "{refused}");
        assert_eq!(refused["code"], "not_session_owner");
        let other = ok(api, "POST", "/api/projects", ROOT, Some(json!({"name": "elsewhere"}))).await;
        let outsider = mint_agent(api, "outsider", &[other["id"].as_str().unwrap()]).await;
        let (code, refused) = call(api, "GET", &s, &outsider, None).await;
        assert_eq!(code, 403, "{refused}");
        let (code, _) = call(api, "GET", &format!("/api/projects/{}/browser/sessions/{sid}", other["id"].as_str().unwrap()), &outsider, None).await;
        assert_eq!(code, 404, "a session is visible only in its own project");

        // Every action is in the node's actions ledger, attributed to the agent.
        let ledger = ok(api, "GET", &format!("/api/projects/{pid}/actions?limit=500"), ROOT, None).await;
        let rows = ledger.as_array().cloned().or_else(|| ledger["actions"].as_array().cloned()).unwrap();
        let click_row = rows.iter().find(|a| a["details"]["action_id"] == click_action.as_str()
            || a["details_json"].as_str().is_some_and(|d| d.contains(&click_action))).unwrap_or_else(|| panic!("click not in ledger: {ledger}"));
        assert_eq!(click_row["action_type"], "browser.click");
        assert_eq!(click_row["actor_name"], "spa-agent");
        let fill_row = rows.iter().find(|a| a["action_type"] == "browser.fill").expect("fill in ledger");
        assert!(!fill_row.to_string().contains("hello-browser"), "fill values stay out of the ledger: {fill_row}");

        // An admin can close any session; Chrome and its profile go away.
        let closed = ok(api, "POST", &format!("{s}/close"), ROOT, None).await;
        assert_eq!(closed["state"], "closed");
        for _ in 0..50 {
            if !process_running(chrome_pid) && !profile_dir.exists() { break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(!process_running(chrome_pid), "Chrome still running after close");
        assert!(!profile_dir.exists(), "profile left behind");
        let (code, gone) = call(api, "POST", &format!("{s}/snapshot"), &agent, Some(json!({}))).await;
        assert_eq!(code, 410, "{gone}");
        node.shutdown();
    });
}

#[test]
fn browser_session_virtual_authenticator_registers_and_asserts() {
    if !chrome_available() {
        eprintln!("skipping WebAuthn browser test: no Chrome or Chromium executable found");
        return;
    }
    run(async {
        let node = start_node().await;
        let api = node.api_addr;
        let pid = active_project(api).await;
        let (port, _hits, rp) = spawn_target(1).await;
        include_scope(api, &pid, port).await;
        let agent = mint_agent(api, "passkey-agent", &[&pid]).await;
        let base = format!("/api/projects/{pid}/browser/sessions");
        let created = ok(api, "POST", &base, &agent, Some(json!({"start_url": format!("http://localhost:{port}/rp")}))).await;
        assert!(created.get("navigation_error").is_none(), "{created}");
        let s = format!("{base}/{}", created["session"]["id"].as_str().unwrap());

        let added = ok(api, "POST", &format!("{s}/webauthn/authenticators"), &agent,
            Some(json!({"protocol": "ctap2", "transport": "internal", "has_resident_key": true, "has_user_verification": true, "is_user_verified": true}))).await;
        let aid = added["authenticator"]["authenticator_id"].as_str().unwrap().to_string();
        let empty = ok(api, "GET", &format!("{s}/webauthn/authenticators/{aid}/credentials"), &agent, None).await;
        assert_eq!(empty["credentials"], json!([]));

        let snap = ok(api, "POST", &format!("{s}/snapshot"), &agent, Some(json!({}))).await;
        ok(api, "POST", &format!("{s}/click"), &agent, Some(json!({"ref": ref_for(&snap, "button \"Register passkey\"")}))).await;
        wait_for_text(api, &s, &agent, "Registration accepted").await;
        let creds = ok(api, "GET", &format!("{s}/webauthn/authenticators/{aid}/credentials"), &agent, None).await;
        let list = creds["credentials"].as_array().unwrap();
        assert_eq!(list.len(), 1, "{creds}");
        assert_eq!(list[0]["rp_id"], "localhost");
        assert_eq!(list[0]["is_resident_credential"], true);
        assert!(!creds.to_string().contains("privateKey") && !creds.to_string().contains("private_key"), "{creds}");
        let stored_id = rp.lock().unwrap().credential.clone().unwrap().0;
        assert_eq!(list[0]["credential_id"], spidertron_core::webauthn::b64url(&stored_id));

        let snap = ok(api, "POST", &format!("{s}/snapshot"), &agent, Some(json!({}))).await;
        ok(api, "POST", &format!("{s}/click"), &agent, Some(json!({"ref": ref_for(&snap, "button \"Sign in with passkey\"")}))).await;
        wait_for_text(api, &s, &agent, "Assertion verified").await;
        assert!(rp.lock().unwrap().verified, "the RP verified the assertion signature");
        let creds = ok(api, "GET", &format!("{s}/webauthn/authenticators/{aid}/credentials"), &agent, None).await;
        assert!(creds["credentials"][0]["sign_count"].as_u64().unwrap() >= 1, "{creds}");

        // Importing needs an explicit private key; removing works on credentials this session made.
        let (code, refused) = call(api, "POST", &format!("{s}/webauthn/authenticators/{aid}"), &agent,
            Some(json!({"op": "import_credential", "rp_id": "localhost", "credential_id": "AAAA"}))).await;
        assert_eq!(code, 400, "{refused}");
        ok(api, "POST", &format!("{s}/webauthn/authenticators/{aid}"), &agent,
            Some(json!({"op": "remove_credential", "credential_id": list[0]["credential_id"]}))).await;
        let creds = ok(api, "GET", &format!("{s}/webauthn/authenticators/{aid}/credentials"), &agent, None).await;
        assert_eq!(creds["credentials"], json!([]));
        node.shutdown();
    });
}

#[test]
fn browser_session_budget_expiry_and_node_shutdown_stop_chrome() {
    if !chrome_available() {
        eprintln!("skipping browser session lifecycle test: no Chrome or Chromium executable found");
        return;
    }
    run(async {
        let node = start_node().await;
        let api = node.api_addr;
        let pid = active_project(api).await;
        let (port, hits, _) = spawn_target(1).await;
        include_scope(api, &pid, port).await;
        let agent = mint_agent(api, "budget-agent", &[&pid]).await;
        let base = format!("/api/projects/{pid}/browser/sessions");

        // A two-request budget: the page and one image are sent, the rest are refused.
        let created = ok(api, "POST", &base, &agent, Some(json!({"max_requests": 2, "idle_timeout_secs": 20,
            "start_url": format!("http://localhost:{port}/many")}))).await;
        let sid = created["session"]["id"].as_str().unwrap().to_string();
        let chrome_pid = created["session"]["chrome_pid"].as_u64().unwrap();
        let profile_dir = std::path::PathBuf::from(created["session"]["profile_dir"].as_str().unwrap());
        let s = format!("{base}/{sid}");
        let mut summary = Value::Null;
        for _ in 0..50 {
            summary = ok(api, "GET", &s, &agent, None).await;
            if summary["requests_blocked"].as_u64().unwrap_or(0) >= 4 { break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(summary["requests_sent"], 2, "{summary}");
        assert_eq!(summary["requests_used"], 2, "{summary}");
        assert!(summary["blocked_by_reason"]["budget_exhausted"].as_u64().unwrap() >= 4, "{summary}");
        let target_hits: Vec<String> = hits.lock().unwrap().iter().map(|h| h.1.clone()).collect();
        assert_eq!(target_hits.len(), 2, "only budgeted requests reach the target: {target_hits:?}");
        let (code, refused) = call(api, "POST", &format!("{s}/navigate"), &agent, Some(json!({"url": format!("http://localhost:{port}/"), "timeout_ms": 3000}))).await;
        assert_eq!(code, 502, "{refused}");
        assert!(refused["error"].as_str().unwrap().contains("budget_exhausted"), "{refused}");
        assert_eq!(hits.lock().unwrap().len(), 2);

        // Idle expiry closes the session and removes Chrome and its profile.
        let mut closed = Value::Null;
        for _ in 0..450 {
            let (code, value) = call(api, "GET", &s, &agent, None).await;
            assert_eq!(code, 200);
            if value["state"] == "closed" { closed = value; break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(closed["close_reason"], "idle timeout", "{closed}");
        for _ in 0..50 {
            if !process_running(chrome_pid) && !profile_dir.exists() { break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(!process_running(chrome_pid), "Chrome still running after idle expiry");
        assert!(!profile_dir.exists());

        // Node shutdown stops every remaining session.
        let created = ok(api, "POST", &base, &agent, Some(json!({}))).await;
        let chrome_pid = created["session"]["chrome_pid"].as_u64().unwrap();
        let profile_dir = std::path::PathBuf::from(created["session"]["profile_dir"].as_str().unwrap());
        assert!(process_running(chrome_pid));
        tokio::task::block_in_place(move || node.shutdown());
        for _ in 0..50 {
            if !process_running(chrome_pid) && !profile_dir.exists() { break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(!process_running(chrome_pid), "Chrome still running after node shutdown");
        assert!(!profile_dir.exists());
    });
}
