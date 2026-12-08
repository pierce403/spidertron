//! A disposable Chrome DevTools session for browser-powered Quickscan discovery.
//! Every page request is paused before network dispatch. Quickscan either fulfills
//! it from a logged Spidertron replay or fails it; a deny-all local proxy is a
//! second boundary for requests that Chrome does not expose through Fetch.

use base64::Engine;
use crate::browser_state::BrowserStateObservation;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use spidertron_core::attribution::new_id;
use spidertron_core::http::{
    decoded_body_view_bounded, find_header_end, parse_raw_response,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::{connect_async, tungstenite::Message};

const MAX_BROWSER_BODY: usize = 8 * 1024 * 1024;

#[derive(Debug)]
pub struct BrowserRequest {
    pub id: String,
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub post_data: Option<String>,
    pub has_post_data: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BrowserFormRequest {
    pub url: String,
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct BrowserPostForm {
    pub index: usize,
    pub submitter_index: Option<usize>,
    pub request: BrowserFormRequest,
}

impl BrowserPostForm {
    pub fn key(&self) -> String {
        format!("{}\0{}\0{}\0{:?}", self.request.url, self.request.body,
            self.index, self.submitter_index)
    }

    pub fn action(&self) -> String {
        match self.submitter_index {
            Some(index) => format!("post-form:{}:{}", self.index, index),
            None => format!("post-form:{}", self.index),
        }
    }
}

#[derive(Debug, Clone)]
pub struct BrowserGetForm {
    pub index: usize,
    pub submitter_index: Option<usize>,
    pub url: String,
}

impl BrowserGetForm {
    pub fn key(&self) -> String {
        format!("{}\0{}\0{:?}", self.url, self.index, self.submitter_index)
    }

    pub fn action(&self) -> String {
        match self.submitter_index {
            Some(index) => format!("get-form:{}:{}", self.index, index),
            None => format!("get-form:{}", self.index),
        }
    }
}

pub enum BrowserEvent {
    Request(BrowserRequest),
    Load,
}

#[derive(Clone)]
pub(crate) struct CdpClient {
    outgoing: mpsc::Sender<Message>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Value>>>>,
    next_id: Arc<AtomicU64>,
}

impl CdpClient {
    pub(crate) async fn send_without_waiting(&self, session_id: &str, method: &str, params: Value) -> Result<(), String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let command = json!({"id":id,"sessionId":session_id,"method":method,"params":params});
        self.outgoing.send(Message::Text(command.to_string().into())).await
            .map_err(|_| format!("Chrome DevTools connection closed before {method}"))
    }

    pub(crate) async fn call(&self, session_id: Option<&str>, method: &str, params: Value) -> Result<Value, String> {
        self.call_timeout(session_id, method, params, Duration::from_secs(15)).await
    }

    pub(crate) async fn call_timeout(&self, session_id: Option<&str>, method: &str, params: Value, timeout: Duration) -> Result<Value, String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        let mut command = json!({"id": id, "method": method, "params": params});
        if let Some(session_id) = session_id {
            command["sessionId"] = Value::String(session_id.to_string());
        }
        if self.outgoing.send(Message::Text(command.to_string().into())).await.is_err() {
            self.pending.lock().unwrap().remove(&id);
            return Err(format!("Chrome DevTools connection closed before {method}"));
        }
        let response = match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(value)) => value,
            _ => {
                self.pending.lock().unwrap().remove(&id);
                return Err(format!("Chrome DevTools timed out during {method}"));
            }
        };
        if let Some(error) = response.get("error") {
            return Err(format!("Chrome DevTools {method}: {error}"));
        }
        Ok(response.get("result").cloned().unwrap_or(Value::Null))
    }
}

pub struct BrowserSession {
    client: CdpClient,
    session_id: String,
    events: mpsc::Receiver<Value>,
    overflow: Arc<AtomicBool>,
    child: Child,
    profile_dir: PathBuf,
    gate: JoinHandle<()>,
    writer: JoinHandle<()>,
    reader: JoinHandle<()>,
}

/// How to start a disposable Chrome. Every launch uses a fresh temporary profile, a
/// deny-all proxy gate and no extensions, sync, or background networking.
pub(crate) struct ChromeLaunch {
    pub(crate) profile_prefix: &'static str,
    pub(crate) window: Option<(u32, u32)>,
    /// Put Chrome and its helpers in their own process group so a close can end them all.
    pub(crate) own_process_group: bool,
    pub(crate) event_capacity: usize,
    /// Which CDP event methods reach the event channel.
    pub(crate) forward_event: fn(&str) -> bool,
}

/// A running Chrome with a connected DevTools client. The owner shuts it down.
pub(crate) struct ChromeProcess {
    pub(crate) client: CdpClient,
    pub(crate) events: mpsc::Receiver<Value>,
    pub(crate) overflow: Arc<AtomicBool>,
    pub(crate) child: Child,
    pub(crate) profile_dir: PathBuf,
    pub(crate) gate: JoinHandle<()>,
    pub(crate) writer: JoinHandle<()>,
    pub(crate) reader: JoinHandle<()>,
}

pub(crate) async fn launch_chrome(options: &ChromeLaunch) -> Result<ChromeProcess, String> {
    let chrome = chrome_executable().ok_or_else(||
        "Chrome/Chromium not found; set SPIDERTRON_CHROME to its executable path".to_string()
    )?;
    let profile_dir = std::env::temp_dir().join(format!("{}{}", options.profile_prefix, new_id()));
    std::fs::create_dir(&profile_dir).map_err(|e| format!("create browser profile: {e}"))?;

    // Chrome can only reach this proxy if a request escapes CDP interception.
    // It never forwards traffic, including CONNECT and WebSocket upgrades.
    let gate_listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(listener) => listener,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&profile_dir);
            return Err(format!("start browser network gate: {e}"));
        }
    };
    let gate_addr = gate_listener.local_addr().map_err(|e| e.to_string())?;
    let gate = tokio::spawn(async move {
        while let Ok((mut socket, _)) = gate_listener.accept().await {
            tokio::spawn(async move {
                let mut head = [0u8; 2048];
                let _ = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut head)).await;
                let _ = socket.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            });
        }
    });

    let mut command = Command::new(chrome);
    command
        .arg("--headless=new")
        .arg("--remote-debugging-port=0")
        .arg(format!("--user-data-dir={}", profile_dir.display()))
        .arg(format!("--proxy-server=http://{gate_addr}"))
        .arg("--proxy-bypass-list=<-loopback>")
        .arg("--disable-background-networking")
        .arg("--disable-default-apps")
        .arg("--disable-extensions")
        .arg("--disable-sync")
        .arg("--disable-quic")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-gpu")
        .arg("--disable-dev-shm-usage");
    if let Some((width, height)) = options.window {
        command.arg(format!("--window-size={width},{height}"));
    }
    #[cfg(unix)]
    if options.own_process_group {
        command.process_group(0);
    }
    let mut child = match command
        .arg("about:blank")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn() {
            Ok(child) => child,
            Err(error) => {
                gate.abort();
                let _ = std::fs::remove_dir_all(&profile_dir);
                return Err(format!("launch Chrome: {error}"));
            }
        };

    let socket_url = match devtools_socket_url(&mut child, &profile_dir).await {
        Ok(url) => url,
        Err(error) => {
            let _ = child.kill().await;
            gate.abort();
            let _ = std::fs::remove_dir_all(&profile_dir);
            return Err(error);
        }
    };
    let (websocket, _) = match connect_async(&socket_url).await {
        Ok(socket) => socket,
        Err(error) => {
            let _ = child.kill().await;
            gate.abort();
            let _ = std::fs::remove_dir_all(&profile_dir);
            return Err(format!("connect Chrome DevTools: {error}"));
        }
    };

    let (mut sink, mut stream) = websocket.split();
    let (outgoing, mut send_queue) = mpsc::channel::<Message>(256);
    let (events_tx, events) = mpsc::channel::<Value>(options.event_capacity);
    let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Value>>>> = Arc::new(Mutex::new(HashMap::new()));
    let pending_reader = Arc::clone(&pending);
    let overflow = Arc::new(AtomicBool::new(false));
    let overflow_reader = Arc::clone(&overflow);
    let forward_event = options.forward_event;
    let writer = tokio::spawn(async move {
        while let Some(message) = send_queue.recv().await {
            if sink.send(message).await.is_err() { break; }
        }
    });
    let reader = tokio::spawn(async move {
        while let Some(Ok(message)) = stream.next().await {
            let Message::Text(text) = message else { continue; };
            let Ok(value) = serde_json::from_str::<Value>(&text) else { continue; };
            if let Some(id) = value.get("id").and_then(Value::as_u64) {
                if let Some(reply) = pending_reader.lock().unwrap().remove(&id) {
                    let _ = reply.send(value);
                }
            } else if value.get("method").and_then(Value::as_str).is_some_and(forward_event)
                && events_tx.try_send(value).is_err()
            {
                overflow_reader.store(true, Ordering::SeqCst);
                break;
            }
        }
    });
    let client = CdpClient { outgoing, pending, next_id: Arc::new(AtomicU64::new(1)) };
    Ok(ChromeProcess { client, events, overflow, child, profile_dir, gate, writer, reader })
}

impl BrowserSession {
    pub async fn launch() -> Result<Self, String> {
        let ChromeProcess { client, events, overflow, child, profile_dir, gate, writer, reader } =
            launch_chrome(&ChromeLaunch {
                profile_prefix: "spidertron-browser-",
                window: None,
                own_process_group: false,
                event_capacity: 256,
                forward_event: |method| matches!(method, "Fetch.requestPaused" | "Page.loadEventFired"),
            }).await?;
        let mut browser = Self {
            client, session_id: String::new(), events, overflow, child,
            profile_dir, gate, writer, reader,
        };
        let setup = async {
            let target = browser.client.call(None, "Target.createTarget", json!({"url":"about:blank"})).await?;
            let target_id = target["targetId"].as_str().ok_or("Chrome did not return a target ID")?;
            let attached = browser.client.call(None, "Target.attachToTarget",
                json!({"targetId":target_id,"flatten":true})).await?;
            browser.session_id = attached["sessionId"].as_str()
                .ok_or("Chrome did not return a session ID")?.to_string();
            browser.call("Page.enable", json!({})).await?;
            browser.call("Runtime.enable", json!({})).await?;
            browser.call("Network.setBypassServiceWorker", json!({"bypass":true})).await?;
            browser.call("Network.setCacheDisabled", json!({"cacheDisabled":true})).await?;
            browser.call("Fetch.enable", json!({"patterns":[{"urlPattern":"*","requestStage":"Request"}]})).await?;
            Ok::<(), String>(())
        }.await;
        if let Err(error) = setup {
            browser.shutdown().await;
            return Err(error);
        }
        Ok(browser)
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        self.client.call(Some(&self.session_id), method, params).await
    }

    pub async fn navigate(&self, url: &str) -> Result<(), String> {
        // Page.navigate waits for the first response, which Fetch has paused.
        // Queue navigation and service Fetch events before waiting for page load.
        self.client.send_without_waiting(&self.session_id, "Page.navigate", json!({"url":url})).await
    }

    pub async fn next_event(&mut self) -> Result<BrowserEvent, String> {
        loop {
            if self.overflow.load(Ordering::SeqCst) {
                return Err("Chrome DevTools event limit exceeded".into());
            }
            let value = self.events.recv().await
                .ok_or("Chrome DevTools connection closed while crawling")?;
            if value.get("sessionId").and_then(Value::as_str) != Some(self.session_id.as_str()) {
                continue;
            }
            match value.get("method").and_then(Value::as_str) {
                Some("Page.loadEventFired") => return Ok(BrowserEvent::Load),
                Some("Fetch.requestPaused") => {
                    let params = &value["params"];
                    let request = &params["request"];
                    let headers = request["headers"].as_object()
                        .map(|headers| headers.iter().filter_map(|(name, value)|
                            value.as_str().map(|value| (name.clone(), value.to_string()))).collect())
                        .unwrap_or_default();
                    return Ok(BrowserEvent::Request(BrowserRequest {
                        id: params["requestId"].as_str().unwrap_or_default().to_string(),
                        url: request["url"].as_str().unwrap_or_default().to_string(),
                        method: request["method"].as_str().unwrap_or_default().to_string(),
                        headers,
                        post_data: request["postData"].as_str().map(str::to_string),
                        has_post_data: request["hasPostData"].as_bool().unwrap_or(false),
                    }));
                }
                _ => {}
            }
        }
    }

    pub async fn fail_request(&self, request_id: &str) -> Result<(), String> {
        self.call("Fetch.failRequest", json!({"requestId":request_id,"errorReason":"BlockedByClient"})).await?;
        Ok(())
    }

    pub async fn fulfill_raw(&self, request_id: &str, raw: &[u8], is_head: bool) -> Result<(), String> {
        fulfill_raw_response(&self.client, &self.session_id, request_id, raw, is_head).await
    }

    pub async fn state_observation(&self) -> Result<BrowserStateObservation, String> {
        let result = self.call("Runtime.evaluate", json!({
            "expression":r#"(() => ({
                url: location.href,
                title: document.title || '',
                visible_text: (document.body?.innerText || '').slice(0, 4096),
                selected_tabs: Array.from(document.querySelectorAll('[role="tab"][aria-selected="true"]'))
                    .slice(0, 8).map(tab => (tab.textContent || '').trim().slice(0, 128)),
                links: Array.from(document.querySelectorAll('a[href], area[href]'))
                    .slice(0, 128).map(link => link.href),
                forms: Array.from(document.forms).slice(0, 32).map(form => {
                    const action = new URL(Reflect.get(HTMLFormElement.prototype, 'action', form), document.baseURI);
                    const controls = Array.from(Reflect.get(HTMLFormElement.prototype, 'elements', form)).slice(0, 32)
                        .map(control => (control.name || '') + ':' + (control.type || ''));
                    return Reflect.get(HTMLFormElement.prototype, 'method', form)
                        + ':' + action.pathname + ':' + controls.join(',');
                }),
                html: (document.documentElement?.outerHTML || '').slice(0, 512 * 1024),
            }))()"#,
            "returnByValue":true,
        })).await?;
        if result.get("exceptionDetails").is_some() {
            return Err("Chrome could not snapshot the rendered state".into());
        }
        let value = &result["result"]["value"];
        let strings = |field: &str| value[field].as_array().into_iter().flatten()
            .filter_map(|item| item.as_str().map(str::to_string)).collect();
        Ok(BrowserStateObservation {
            url: value["url"].as_str().unwrap_or_default().to_string(),
            title: value["title"].as_str().unwrap_or_default().to_string(),
            visible_text: value["visible_text"].as_str().unwrap_or_default().to_string(),
            selected_tabs: strings("selected_tabs"),
            links: strings("links"),
            forms: strings("forms"),
            html: value["html"].as_str().unwrap_or_default().to_string(),
        })
    }

    /// Only tab controls are activated automatically. Submit buttons and
    /// generic click handlers can perform arbitrary application mutations.
    pub async fn tab_candidates(&self) -> Result<Vec<usize>, String> {
        let result = self.call("Runtime.evaluate", json!({
            "expression":r#"Array.from(document.querySelectorAll('[role="tab"]')).flatMap((tab, index) => {
                const style = getComputedStyle(tab);
                return tab.getClientRects().length && style.visibility !== 'hidden'
                    && !tab.disabled && tab.getAttribute('aria-disabled') !== 'true'
                    && tab.getAttribute('aria-selected') !== 'true' ? [index] : [];
            })"#,
            "returnByValue":true,
        })).await?;
        if result.get("exceptionDetails").is_some() {
            return Err("Chrome could not inspect tab controls".into());
        }
        Ok(result["result"]["value"].as_array().into_iter().flatten()
            .filter_map(|index| index.as_u64().and_then(|index| usize::try_from(index).ok()))
            .take(8).collect())
    }

    pub async fn activate_tab(&self, index: usize) -> Result<bool, String> {
        let result = self.call("Runtime.evaluate", json!({
            "expression":format!(r#"(() => {{
                const tab = document.querySelectorAll('[role="tab"]')[{index}];
                if (!tab || !tab.getClientRects().length
                    || getComputedStyle(tab).visibility === 'hidden' || tab.disabled
                    || tab.getAttribute('aria-disabled') === 'true'
                    || tab.getAttribute('aria-selected') === 'true') return false;
                tab.click(); return true;
            }})()"#),
            "returnByValue":true,
        })).await?;
        if result.get("exceptionDetails").is_some() {
            return Err("Chrome could not activate tab control".into());
        }
        Ok(result["result"]["value"].as_bool().unwrap_or(false))
    }

    /// Construct GET form URLs from successful controls. Queue scope checks
    /// decide where to crawl; handler activation is stricter and same-origin.
    pub async fn get_forms(&self) -> Result<Vec<BrowserGetForm>, String> {
        let result = self.call("Runtime.evaluate", json!({
            "expression":r#"Array.from(document.forms).slice(0, 32).flatMap((form, index) => {
                if (Element.prototype.querySelector.call(form, 'input[type="password"], input[type="file"]')) return [];
                const buttons = Array.from(document.querySelectorAll('button, input')).filter(el =>
                    el.form === form && (el.type === 'submit' || el.type === 'image'));
                const choices = buttons.length ? buttons.map((el, submitterIndex) =>
                    ({el, submitterIndex})) : [{el:null, submitterIndex:null}];
                return choices.flatMap(({el, submitterIndex}) => {
                    if (el && (el.disabled || !el.getClientRects().length
                        || getComputedStyle(el).visibility === 'hidden')) return [];
                    if ((el?.hasAttribute('formmethod') ? el.formMethod : Reflect.get(HTMLFormElement.prototype, 'method', form)).toLowerCase() !== 'get') return [];
                    try {
                        const url = new URL(el?.hasAttribute('formaction') ? el.formAction : Reflect.get(HTMLFormElement.prototype, 'action', form), document.baseURI);
                        if (!['http:', 'https:'].includes(url.protocol)) return [];
                        const query = new URLSearchParams(url.search);
                        for (const [name, value] of new FormData(form, el || undefined)) {
                            if (typeof value !== 'string') return [];
                            query.append(name, value);
                        }
                        url.search = query.toString();
                        if (url.href.length > 32768) return [];
                        return [{index, submitterIndex, url:url.href}];
                    } catch (_) { return []; }
                });
            }).slice(0, 8)"#,
            "returnByValue":true,
        })).await?;
        if result.get("exceptionDetails").is_some() {
            return Err("Chrome could not inspect GET forms".into());
        }
        Ok(result["result"]["value"].as_array().into_iter().flatten()
            .filter_map(|form| Some(BrowserGetForm {
                index: usize::try_from(form["index"].as_u64()?).ok()?,
                submitter_index: form["submitterIndex"].as_u64()
                    .and_then(|index| usize::try_from(index).ok()),
                url: form["url"].as_str()?.to_string(),
            })).collect())
    }

    /// Run a GET form's submit listeners while suppressing native navigation.
    /// The captured GET URL is crawled separately through Quickscan's queue.
    pub async fn submit_get_form(&self, candidate: &BrowserGetForm) -> Result<bool, String> {
        let expected = serde_json::to_string(&candidate.url).map_err(|e| e.to_string())?;
        let submitter_index = candidate.submitter_index.map_or("null".to_string(), |index| index.to_string());
        let expression = format!(r#"(() => {{
            const form = document.forms[{index}];
            if (!form || !Element.prototype.getClientRects.call(form).length
                || Element.prototype.querySelector.call(form, 'input[type="password"], input[type="file"]')) return false;
            const buttons = Array.from(document.querySelectorAll('button, input')).filter(el =>
                el.form === form && (el.type === 'submit' || el.type === 'image'));
            const submitterIndex = {submitter_index};
            if (submitterIndex === null && buttons.length) return false;
            const submitter = submitterIndex === null ? null : buttons[submitterIndex];
            if (submitterIndex !== null && (!submitter || submitter.disabled
                || !submitter.getClientRects().length
                || getComputedStyle(submitter).visibility === 'hidden')) return false;
            if ((submitter?.hasAttribute('formmethod') ? submitter.formMethod : Reflect.get(HTMLFormElement.prototype, 'method', form)).toLowerCase() !== 'get'
                || (!Reflect.get(HTMLFormElement.prototype, 'noValidate', form)
                    && !submitter?.formNoValidate && !HTMLFormElement.prototype.checkValidity.call(form))) return false;
            const url = new URL(submitter?.hasAttribute('formaction') ? submitter.formAction : Reflect.get(HTMLFormElement.prototype, 'action', form), document.baseURI);
            const query = new URLSearchParams(url.search);
            for (const [name, value] of new FormData(form, submitter || undefined)) {{
                if (typeof value !== 'string') return false;
                query.append(name, value);
            }}
            url.search = query.toString();
            if (url.href !== {expected} || url.origin !== location.origin) return false;
            EventTarget.prototype.addEventListener.call(form, 'submit', event => event.preventDefault(), {{capture:true, once:true}});
            HTMLFormElement.prototype.requestSubmit.call(form, submitter || undefined);
            return true;
        }})()"#, index=candidate.index);
        let result = self.call("Runtime.evaluate", json!({
            "expression":expression,
            "returnByValue":true,
        })).await?;
        if result.get("exceptionDetails").is_some() {
            return Err("Chrome could not activate GET form".into());
        }
        Ok(result["result"]["value"].as_bool().unwrap_or(false))
    }

    /// Extract bounded successful POST forms from the rendered state. Sending
    /// them is a separate, opt-in step through intercepted browser fetches.
    pub async fn post_form_requests(&self) -> Result<Vec<BrowserPostForm>, String> {
        let result = self.call("Runtime.evaluate", json!({
            "expression":r#"Array.from(document.forms).slice(0, 32).flatMap((form, index) => {
                if (!Element.prototype.getClientRects.call(form).length
                    || Element.prototype.querySelector.call(form, 'input[type="password"], input[type="file"]')) return [];
                const buttons = Array.from(document.querySelectorAll('button, input')).filter(el =>
                    el.form === form && (el.type === 'submit' || el.type === 'image'));
                const choices = buttons.length ? buttons.map((el, submitterIndex) =>
                    ({el, submitterIndex})) : [{el:null, submitterIndex:null}];
                return choices.flatMap(({el, submitterIndex}) => {
                    if (el && (el.disabled || !el.getClientRects().length
                        || getComputedStyle(el).visibility === 'hidden')) return [];
                    if (!Reflect.get(HTMLFormElement.prototype, 'noValidate', form)
                        && !el?.formNoValidate && !HTMLFormElement.prototype.checkValidity.call(form)) return [];
                    if ((el?.hasAttribute('formmethod') ? el.formMethod : Reflect.get(HTMLFormElement.prototype, 'method', form)).toLowerCase() !== 'post'
                        || (el?.hasAttribute('formenctype') ? el.formEnctype : Reflect.get(HTMLFormElement.prototype, 'enctype', form)).toLowerCase()
                            !== 'application/x-www-form-urlencoded') return [];
                    try {
                        const action = new URL(el?.hasAttribute('formaction') ? el.formAction : Reflect.get(HTMLFormElement.prototype, 'action', form), document.baseURI);
                        if (action.origin !== location.origin || !['http:', 'https:'].includes(action.protocol)) return [];
                        const body = new URLSearchParams();
                        for (const [name, value] of new FormData(form, el || undefined)) {
                            if (typeof value !== 'string') return [];
                            body.append(name, value);
                        }
                        const encoded = body.toString();
                        if (!encoded || encoded.length > 32768) return [];
                        return [{index, submitterIndex, url: action.href, body: encoded}];
                    } catch (_) { return []; }
                });
            }).slice(0, 8)"#,
            "returnByValue":true,
        })).await?;
        if result.get("exceptionDetails").is_some() {
            return Err("Chrome could not inspect POST forms".into());
        }
        Ok(result["result"]["value"].as_array().into_iter().flatten()
            .filter_map(|form| Some(BrowserPostForm {
                index: usize::try_from(form["index"].as_u64()?).ok()?,
                submitter_index: form["submitterIndex"].as_u64()
                    .and_then(|index| usize::try_from(index).ok()),
                request: BrowserFormRequest {
                    url: form["url"].as_str()?.to_string(),
                    body: form["body"].as_str()?.to_string(),
                },
            })).collect())
    }

    /// Run an opted-in POST form's JavaScript submit listeners, suppressing
    /// the default navigation. All requests still pass through Fetch pause.
    pub async fn submit_post_form(&self, candidate: &BrowserPostForm) -> Result<bool, String> {
        let expected_url = serde_json::to_string(&candidate.request.url).map_err(|e| e.to_string())?;
        let expected_body = serde_json::to_string(&candidate.request.body).map_err(|e| e.to_string())?;
        let submitter_index = candidate.submitter_index.map_or("null".to_string(), |index| index.to_string());
        let expression = format!(r#"(() => {{
            const form = document.forms[{index}];
            if (!form || !Element.prototype.getClientRects.call(form).length
                || Element.prototype.querySelector.call(form, 'input[type="password"], input[type="file"]')) return false;
            const buttons = Array.from(document.querySelectorAll('button, input')).filter(el =>
                el.form === form && (el.type === 'submit' || el.type === 'image'));
            const submitterIndex = {submitter_index};
            if (submitterIndex === null && buttons.length) return false;
            const submitter = submitterIndex === null ? null : buttons[submitterIndex];
            if (submitterIndex !== null && (!submitter || submitter.disabled
                || !submitter.getClientRects().length
                || getComputedStyle(submitter).visibility === 'hidden')) return false;
            if ((submitter?.hasAttribute('formmethod') ? submitter.formMethod : Reflect.get(HTMLFormElement.prototype, 'method', form)).toLowerCase() !== 'post'
                || (submitter?.hasAttribute('formenctype') ? submitter.formEnctype : Reflect.get(HTMLFormElement.prototype, 'enctype', form)).toLowerCase()
                    !== 'application/x-www-form-urlencoded'
                || (!Reflect.get(HTMLFormElement.prototype, 'noValidate', form)
                    && !submitter?.formNoValidate && !HTMLFormElement.prototype.checkValidity.call(form))) return false;
            const action = new URL(submitter?.hasAttribute('formaction') ? submitter.formAction : Reflect.get(HTMLFormElement.prototype, 'action', form), document.baseURI);
            if (action.href !== {expected_url} || action.origin !== location.origin) return false;
            const body = new URLSearchParams();
            for (const [name, value] of new FormData(form, submitter || undefined)) {{
                if (typeof value !== 'string') return false;
                body.append(name, value);
            }}
            if (body.toString() !== {expected_body}) return false;
            EventTarget.prototype.addEventListener.call(form, 'submit', event => event.preventDefault(), {{capture:true, once:true}});
            HTMLFormElement.prototype.requestSubmit.call(form, submitter || undefined);
            return true;
        }})()"#, index=candidate.index);
        let result = self.call("Runtime.evaluate", json!({
            "expression":expression,
            "returnByValue":true,
        })).await?;
        if result.get("exceptionDetails").is_some() {
            return Err("Chrome could not activate POST form".into());
        }
        Ok(result["result"]["value"].as_bool().unwrap_or(false))
    }

    pub async fn fetch_post_form(&self, form: &BrowserFormRequest) -> Result<(), String> {
        let url = serde_json::to_string(&form.url).map_err(|e| e.to_string())?;
        let body = serde_json::to_string(&form.body).map_err(|e| e.to_string())?;
        let expression = format!(r#"(() => {{
            fetch({url}, {{method:'POST', headers:{{'Content-Type':'application/x-www-form-urlencoded'}},
                body:{body}, credentials:'same-origin'}}).catch(() => {{}});
            return true;
        }})()"#);
        let result = self.call("Runtime.evaluate", json!({
            "expression":expression,
            "returnByValue":true,
        })).await?;
        if result.get("exceptionDetails").is_some() || result["result"]["value"] != true {
            return Err("Chrome could not dispatch POST form fetch".into());
        }
        Ok(())
    }

    pub async fn shutdown(&mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        self.gate.abort();
        self.writer.abort();
        self.reader.abort();
        let _ = std::fs::remove_dir_all(&self.profile_dir);
    }
}

impl Drop for BrowserSession {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        self.gate.abort();
        self.writer.abort();
        self.reader.abort();
    }
}

/// Answer a paused Fetch request with a recorded raw HTTP response. Hop-by-hop and framing
/// headers are dropped because the decoded body is handed to Chrome directly.
pub(crate) async fn fulfill_raw_response(client: &CdpClient, session_id: &str, request_id: &str, raw: &[u8], is_head: bool) -> Result<(), String> {
    let response = parse_raw_response(raw).map_err(|e| format!("browser response parse: {e}"))?;
    let body_offset = find_header_end(raw).map(|(_, offset, _)| offset)
        .ok_or("browser response missing header boundary")?;
    let decoded = decoded_body_view_bounded(raw, &response.headers, body_offset, MAX_BROWSER_BODY);
    if decoded.truncated || decoded.error.is_some() {
        return Err(format!("browser response could not be decoded within {} bytes", MAX_BROWSER_BODY));
    }
    let body = if is_head || response.status_code == 204 || response.status_code == 304 {
        Vec::new()
    } else {
        decoded.bytes
    };
    let mut headers: Vec<Value> = response.headers.iter()
        .filter(|header| !matches!(header.name.to_ascii_lowercase().as_str(),
            "transfer-encoding" | "content-encoding" | "content-length" | "connection" |
            "proxy-connection" | "keep-alive" | "upgrade" | "alt-svc"))
        .map(|header| json!({"name":header.name,"value":header.value}))
        .collect();
    headers.push(json!({"name":"Content-Length","value":body.len().to_string()}));
    client.call(Some(session_id), "Fetch.fulfillRequest", json!({
        "requestId":request_id,
        "responseCode":response.status_code,
        "responseHeaders":headers,
        "body":base64::engine::general_purpose::STANDARD.encode(body),
    })).await?;
    Ok(())
}

async fn devtools_socket_url(child: &mut Child, profile_dir: &Path) -> Result<String, String> {
    let port_file = profile_dir.join("DevToolsActivePort");
    // Shared CI runners can take substantially longer than an idle workstation
    // to start Chrome while the rest of the workspace tests run in parallel.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    while tokio::time::Instant::now() < deadline {
        if let Ok(contents) = tokio::fs::read_to_string(&port_file).await {
            let mut lines = contents.lines();
            if let (Some(port), Some(path)) = (lines.next(), lines.next()) {
                if port.parse::<u16>().is_ok() && path.starts_with("/devtools/browser/") {
                    return Ok(format!("ws://127.0.0.1:{port}{path}"));
                }
            }
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("Chrome exited before DevTools started: {status}"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err("Chrome did not open its DevTools socket within 45 seconds".into())
}

pub(crate) fn chrome_executable() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SPIDERTRON_CHROME") {
        let path = PathBuf::from(path);
        return path.is_file().then_some(path);
    }
    let names: &[&str] = if cfg!(windows) {
        &["chrome.exe", "chromium.exe"]
    } else {
        &["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"]
    };
    if let Some(search_path) = std::env::var_os("PATH") {
        for directory in std::env::split_paths(&search_path) {
            for name in names {
                let candidate = directory.join(name);
                if candidate.is_file() { return Some(candidate); }
            }
        }
    }
    let known: &[&str] = if cfg!(target_os = "macos") {
        &["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
    } else if cfg!(windows) {
        &["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
          "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe"]
    } else {
        &[]
    };
    known.iter().map(PathBuf::from).find(|path| path.is_file())
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn headless_chrome_opens_a_confined_devtools_session() {
        if chrome_executable().is_none() { return; }
        let mut browser = BrowserSession::launch().await.unwrap();
        let state = browser.state_observation().await.unwrap();
        assert_eq!(state.url, "about:blank");
        assert!(state.html.contains("<html"));
        browser.shutdown().await;
    }
}
