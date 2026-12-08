//! `spidertron browser`: drive a project-bound headless browser session on the daemon.
//!
//! Every request the page sends goes through the session's project (Include scope, request
//! budget, rate, resource pools) and is recorded as an exchange attributed to this
//! credential. Element refs (`e12`) come from `browser snapshot`.

use anyhow::{anyhow, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::PathBuf;

#[derive(clap::Args, Debug, Clone)]
pub(crate) struct BrowserArgs {
    #[command(subcommand)]
    command: BrowserCommand,
}

#[derive(clap::Args, Debug, Clone)]
pub(crate) struct Target {
    /// Element ref from `browser snapshot` (for example e12)
    #[arg(long = "ref", value_name = "REF")]
    reference: Option<String>,
    /// CSS selector instead of a ref
    #[arg(long, conflicts_with = "reference")]
    selector: Option<String>,
}

impl Target {
    fn json(&self) -> Value {
        json!({"ref": self.reference, "selector": self.selector})
    }
}

#[derive(clap::Subcommand, Debug, Clone)]
enum BrowserCommand {
    /// Start a headless browser session in the project (the URL must be in Include scope)
    Create(CreateArgs),
    /// List this project's browser sessions
    List,
    /// Show one session's state
    Show(ShowArgs),
    /// Open a URL (must be in Include scope)
    Navigate(NavigateArgs),
    /// The page as a compact role tree with element refs
    Snapshot(SnapshotArgs),
    /// Capture a PNG screenshot
    Screenshot(ScreenshotArgs),
    /// Click an element (a real mouse click unless it is covered; --force uses a DOM click)
    Click(ClickArgs),
    /// Set a text field's value (fires input and change events)
    Fill(FillArgs),
    /// Type text with key events, into the focused element or the given one
    Type(TypeArgs),
    /// Press a key or combination, such as Enter or Control+a
    Press(PressArgs),
    /// Choose options of a <select> by value or label
    Select(SelectArgs),
    /// Wait for a selector state and/or network idle (bounded)
    Wait(WaitArgs),
    /// Evaluate JavaScript in the page (the session must allow script)
    Eval(EvalArgs),
    /// Console messages and uncaught exceptions
    Console(ConsoleArgs),
    /// List dialogs, or accept or dismiss the open one
    Dialog(DialogArgs),
    /// Requests the page sent or was refused, with exchange IDs
    Network(NetworkArgs),
    /// The session's action log
    Actions(ActionsArgs),
    /// Cookies: get, set, delete or clear
    Cookies(CookiesArgs),
    /// localStorage or sessionStorage: get, set, remove or clear
    Storage(StorageArgs),
    /// Downloads; with --guid, save one to --output-file
    Downloads(DownloadsArgs),
    /// Virtual WebAuthn authenticators in the session
    Authenticator(AuthenticatorArgs),
    /// Close the session; Chrome and its profile are removed
    Close(CloseArgs),
}

#[derive(clap::Args, Debug, Clone)]
struct CreateArgs {
    /// Page to open once the browser is ready
    #[arg(long)]
    url: Option<String>,
    #[arg(long)]
    name: Option<String>,
    #[arg(long, default_value_t = 1280)]
    width: u32,
    #[arg(long, default_value_t = 800)]
    height: u32,
    /// Close the session after this many idle seconds (default 900)
    #[arg(long)]
    idle_timeout_secs: Option<u64>,
    /// Most requests the page may send (default 2000)
    #[arg(long)]
    max_requests: Option<u32>,
    #[arg(long)]
    requests_per_second: Option<f64>,
    /// Resource pool for this session's requests
    #[arg(long)]
    pool: Option<String>,
    /// Allow `browser eval` in this session
    #[arg(long, default_value_t = false)]
    allow_script: bool,
    /// Load cookies from this Session/Identity profile
    #[arg(long)]
    identity: Option<String>,
}

#[derive(clap::Args, Debug, Clone)]
struct ShowArgs {
    /// The session ID
    session: String,
}

#[derive(clap::Args, Debug, Clone)]
struct NavigateArgs {
    session: String,
    url: String,
    /// load, networkidle or none
    #[arg(long, default_value = "load")]
    wait: String,
    #[arg(long)]
    timeout_ms: Option<u64>,
}

#[derive(clap::Args, Debug, Clone)]
struct SnapshotArgs {
    session: String,
    /// Include the page's HTML (bounded)
    #[arg(long, default_value_t = false)]
    html: bool,
    #[arg(long)]
    max_html_chars: Option<usize>,
}

#[derive(clap::Args, Debug, Clone)]
struct ScreenshotArgs {
    session: String,
    #[arg(long, value_name = "PATH")]
    output_file: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    full_page: bool,
    /// Fetch the last captured screenshot instead of taking a new one
    #[arg(long, default_value_t = false)]
    latest: bool,
}

#[derive(clap::Args, Debug, Clone)]
struct ClickArgs {
    session: String,
    #[command(flatten)]
    target: Target,
    #[arg(long)]
    button: Option<String>,
    #[arg(long)]
    click_count: Option<u32>,
    #[arg(long, default_value_t = false)]
    force: bool,
}

#[derive(clap::Args, Debug, Clone)]
struct FillArgs {
    session: String,
    #[command(flatten)]
    target: Target,
    #[arg(long, conflicts_with = "value_stdin")]
    value: Option<String>,
    /// Read the value from standard input (keeps it out of the shell history)
    #[arg(long, default_value_t = false)]
    value_stdin: bool,
}

#[derive(clap::Args, Debug, Clone)]
struct TypeArgs {
    session: String,
    text: String,
    #[command(flatten)]
    target: Target,
}

#[derive(clap::Args, Debug, Clone)]
struct PressArgs {
    session: String,
    key: String,
    #[command(flatten)]
    target: Target,
}

#[derive(clap::Args, Debug, Clone)]
struct SelectArgs {
    session: String,
    #[command(flatten)]
    target: Target,
    #[arg(long = "value", required = true)]
    values: Vec<String>,
}

#[derive(clap::Args, Debug, Clone)]
struct WaitArgs {
    session: String,
    #[arg(long)]
    selector: Option<String>,
    /// visible, hidden, attached or detached
    #[arg(long)]
    state: Option<String>,
    #[arg(long, default_value_t = false)]
    network_idle: bool,
    #[arg(long)]
    timeout_ms: Option<u64>,
}

#[derive(clap::Args, Debug, Clone)]
struct EvalArgs {
    session: String,
    expression: String,
    #[arg(long)]
    timeout_ms: Option<u64>,
}

#[derive(clap::Args, Debug, Clone)]
struct ConsoleArgs {
    session: String,
    #[arg(long, default_value_t = 0)]
    after: u64,
}

#[derive(clap::Args, Debug, Clone)]
struct DialogArgs {
    session: String,
    /// accept or dismiss; omit to list
    action: Option<String>,
    #[arg(long)]
    prompt_text: Option<String>,
}

#[derive(clap::Args, Debug, Clone)]
struct NetworkArgs {
    session: String,
    #[arg(long, default_value_t = 0)]
    after: u64,
}

#[derive(clap::Args, Debug, Clone)]
struct ActionsArgs {
    /// The session ID
    session: String,
}

#[derive(clap::Args, Debug, Clone)]
struct CookiesArgs {
    session: String,
    #[arg(default_value = "get")]
    op: String,
    #[arg(long = "url")]
    urls: Vec<String>,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    value: Option<String>,
    #[arg(long)]
    domain: Option<String>,
    #[arg(long)]
    path: Option<String>,
}

#[derive(clap::Args, Debug, Clone)]
struct StorageArgs {
    session: String,
    op: String,
    #[arg(long)]
    key: Option<String>,
    #[arg(long)]
    value: Option<String>,
    /// local or session
    #[arg(long, default_value = "local")]
    kind: String,
}

#[derive(clap::Args, Debug, Clone)]
struct DownloadsArgs {
    session: String,
    #[arg(long)]
    guid: Option<String>,
    #[arg(long, value_name = "PATH")]
    output_file: Option<PathBuf>,
}

#[derive(clap::Args, Debug, Clone)]
struct AuthenticatorArgs {
    session: String,
    /// add, list, credentials, remove-credential, clear, set-verified, unset-verified or remove
    op: String,
    /// Authenticator ID (all but add and list)
    #[arg(long)]
    id: Option<String>,
    #[arg(long)]
    credential_id: Option<String>,
    /// ctap2 or u2f (add)
    #[arg(long, default_value = "ctap2")]
    protocol: String,
    /// internal, usb, nfc, ble or hybrid (add)
    #[arg(long, default_value = "internal")]
    transport: String,
    #[arg(long, default_value_t = false)]
    no_resident_key: bool,
    #[arg(long, default_value_t = false)]
    no_user_verification: bool,
}

#[derive(clap::Args, Debug, Clone)]
struct CloseArgs {
    /// The session ID
    session: String,
}

fn write_file(path: &PathBuf, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes).map_err(|e| anyhow!("cannot write {}: {e}", path.display()))
}

pub(crate) async fn run_browser(cli: &crate::Cli, args: BrowserArgs) -> Result<()> {
    let client = crate::ApiClient::new(cli)?;
    let pid = client.resolve_project_id(&cli.project).await?;
    let base = format!("/api/projects/{pid}/browser/sessions");
    let at = |sid: &str, rest: &str| format!("{base}/{}{rest}", crate::urlencode(sid));
    let mut out = std::io::stdout().lock();
    let value = match args.command {
        BrowserCommand::Create(CreateArgs { url, name, width, height, idle_timeout_secs, max_requests, requests_per_second, pool, allow_script, identity }) => {
            let v = client.request_json("POST", &base, Some(json!({
                "start_url": url, "name": name, "viewport_width": width, "viewport_height": height,
                "idle_timeout_secs": idle_timeout_secs, "max_requests": max_requests, "requests_per_second": requests_per_second,
                "pool_id": pool, "allow_script": allow_script, "identity_session_id": identity,
            }))).await?;
            if !cli.json {
                let s = &v["session"];
                writeln!(out, "session {} ({}) url {}", s["id"].as_str().unwrap_or(""), s["name"].as_str().unwrap_or(""), s["url"].as_str().unwrap_or(""))?;
                if let Some(e) = v.get("navigation_error") {
                    writeln!(out, "navigation failed: {}", e["error"].as_str().unwrap_or(&e.to_string()))?;
                }
                return Ok(());
            }
            v
        }
        BrowserCommand::List => {
            let v = client.request_json("GET", &base, None).await?;
            if !cli.json {
                for s in v["sessions"].as_array().into_iter().flatten() {
                    writeln!(out, "{}  {:7} {}  sent {} blocked {}  {}", s["id"].as_str().unwrap_or(""), s["state"].as_str().unwrap_or(""),
                        s["name"].as_str().unwrap_or(""), s["requests_sent"], s["requests_blocked"], s["url"].as_str().unwrap_or(""))?;
                }
                return Ok(());
            }
            v
        }
        BrowserCommand::Show(ShowArgs { session }) => client.request_json("GET", &at(&session, ""), None).await?,
        BrowserCommand::Navigate(NavigateArgs { session, url, wait, timeout_ms }) => {
            client.request_json("POST", &at(&session, "/navigate"), Some(json!({"url": url, "wait": wait, "timeout_ms": timeout_ms}))).await?
        }
        BrowserCommand::Snapshot(SnapshotArgs { session, html, max_html_chars }) => {
            let v = client.request_json("POST", &at(&session, "/snapshot"), Some(json!({"include_html": html, "max_html_chars": max_html_chars}))).await?;
            if !cli.json {
                writeln!(out, "{} — {}", v["title"].as_str().unwrap_or(""), v["url"].as_str().unwrap_or(""))?;
                write!(out, "{}", v["tree"]["text"].as_str().unwrap_or(""))?;
                if v["tree"]["truncated"] == true || v["elements_truncated"] == true {
                    writeln!(out, "(snapshot truncated)")?;
                }
                if let Some(html) = v["html"].as_str() {
                    writeln!(out, "\n{html}")?;
                }
                return Ok(());
            }
            v
        }
        BrowserCommand::Screenshot(ScreenshotArgs { session, output_file, full_page, latest }) => {
            let v = if latest {
                client.request_json("GET", &at(&session, "/screenshot"), None).await?
            } else {
                client.request_json("POST", &at(&session, "/screenshot"), Some(json!({"full_page": full_page}))).await?
            };
            let png = STANDARD.decode(v["png_base64"].as_str().unwrap_or("")).map_err(|e| anyhow!("bad screenshot data: {e}"))?;
            match output_file {
                Some(path) => {
                    write_file(&path, &png)?;
                    let summary = json!({"output_file": path.display().to_string(), "bytes": png.len(), "captured_at_ms": v["captured_at_ms"], "action_id": v["action_id"]});
                    if cli.json { summary } else {
                        writeln!(out, "wrote {} bytes to {}", png.len(), path.display())?;
                        return Ok(());
                    }
                }
                None if cli.json => v,
                None => return Err(anyhow!("give --output-file PATH to save the PNG (or --json for base64)")),
            }
        }
        BrowserCommand::Click(ClickArgs { session, target, button, click_count, force }) => {
            let mut body = target.json();
            body["button"] = json!(button);
            body["click_count"] = json!(click_count);
            body["force"] = json!(force);
            client.request_json("POST", &at(&session, "/click"), Some(body)).await?
        }
        BrowserCommand::Fill(FillArgs { session, target, value, value_stdin }) => {
            let value = if value_stdin {
                let mut buf = String::new();
                std::io::stdin().lock().take(64 * 1024 + 1).read_to_string(&mut buf)?;
                buf.strip_suffix('\n').map(str::to_string).unwrap_or(buf)
            } else {
                value.ok_or_else(|| anyhow!("give --value or --value-stdin"))?
            };
            let mut body = target.json();
            body["value"] = json!(value);
            client.request_json("POST", &at(&session, "/fill"), Some(body)).await?
        }
        BrowserCommand::Type(TypeArgs { session, text, target }) => {
            let mut body = target.json();
            body["text"] = json!(text);
            client.request_json("POST", &at(&session, "/type"), Some(body)).await?
        }
        BrowserCommand::Press(PressArgs { session, key, target }) => {
            let mut body = target.json();
            body["key"] = json!(key);
            client.request_json("POST", &at(&session, "/press"), Some(body)).await?
        }
        BrowserCommand::Select(SelectArgs { session, target, values }) => {
            let mut body = target.json();
            body["values"] = json!(values);
            client.request_json("POST", &at(&session, "/select"), Some(body)).await?
        }
        BrowserCommand::Wait(WaitArgs { session, selector, state, network_idle, timeout_ms }) => {
            client.request_json("POST", &at(&session, "/wait"), Some(json!({"selector": selector, "state": state, "network_idle": network_idle, "timeout_ms": timeout_ms}))).await?
        }
        BrowserCommand::Eval(EvalArgs { session, expression, timeout_ms }) => {
            client.request_json("POST", &at(&session, "/eval"), Some(json!({"expression": expression, "timeout_ms": timeout_ms}))).await?
        }
        BrowserCommand::Console(ConsoleArgs { session, after }) => {
            let v = client.request_json("GET", &at(&session, &format!("/console?after={after}")), None).await?;
            if !cli.json {
                for e in v["entries"].as_array().into_iter().flatten() {
                    writeln!(out, "#{} [{}] {}", e["seq"], e["level"].as_str().unwrap_or(""), e["text"].as_str().unwrap_or(""))?;
                }
                return Ok(());
            }
            v
        }
        BrowserCommand::Dialog(DialogArgs { session, action, prompt_text }) => match action {
            None => client.request_json("GET", &at(&session, "/dialogs"), None).await?,
            Some(action) => client.request_json("POST", &at(&session, "/dialog"), Some(json!({"action": action, "prompt_text": prompt_text}))).await?,
        },
        BrowserCommand::Network(NetworkArgs { session, after }) => {
            let v = client.request_json("GET", &at(&session, &format!("/network?after={after}")), None).await?;
            if !cli.json {
                for e in v["entries"].as_array().into_iter().flatten() {
                    let detail = match e["status"].as_str() {
                        Some("sent") => format!("{} exchange {}", e["status_code"], e["exchange_id"].as_str().unwrap_or("")),
                        _ => e["reason"].as_str().unwrap_or("").to_string(),
                    };
                    writeln!(out, "#{} {:7} {:6} {}  {}", e["seq"], e["status"].as_str().unwrap_or(""), e["method"].as_str().unwrap_or(""), e["url"].as_str().unwrap_or(""), detail)?;
                }
                writeln!(out, "sent {} blocked {} failed {}", v["requests_sent"], v["requests_blocked"], v["requests_failed"])?;
                return Ok(());
            }
            v
        }
        BrowserCommand::Actions(ActionsArgs { session }) => client.request_json("GET", &at(&session, "/actions"), None).await?,
        BrowserCommand::Cookies(CookiesArgs { session, op, urls, name, value, domain, path }) => {
            let cookie = name.map(|name| json!({"name": name, "value": value, "url": urls.first(), "domain": domain, "path": path}));
            client.request_json("POST", &at(&session, "/cookies"), Some(json!({"op": op, "urls": urls, "cookie": cookie}))).await?
        }
        BrowserCommand::Storage(StorageArgs { session, op, key, value, kind }) => {
            client.request_json("POST", &at(&session, "/storage"), Some(json!({"op": op, "kind": kind, "key": key, "value": value}))).await?
        }
        BrowserCommand::Downloads(DownloadsArgs { session, guid, output_file }) => match guid {
            None => client.request_json("GET", &at(&session, "/downloads"), None).await?,
            Some(guid) => {
                let v = client.request_json("GET", &at(&session, &format!("/downloads/{}", crate::urlencode(&guid))), None).await?;
                let bytes = STANDARD.decode(v["data_base64"].as_str().unwrap_or("")).map_err(|e| anyhow!("bad download data: {e}"))?;
                let path = output_file.ok_or_else(|| anyhow!("give --output-file PATH to save the download"))?;
                write_file(&path, &bytes)?;
                json!({"output_file": path.display().to_string(), "bytes": bytes.len(), "download": v["download"]})
            }
        },
        BrowserCommand::Authenticator(AuthenticatorArgs { session, op, id, credential_id, protocol, transport, no_resident_key, no_user_verification }) => {
            let need_id = || id.clone().ok_or_else(|| anyhow!("give --id AUTHENTICATOR_ID"));
            let auth_path = |aid: &str, rest: &str| at(&session, &format!("/webauthn/authenticators/{}{rest}", crate::urlencode(aid)));
            match op.as_str() {
                "add" => client.request_json("POST", &at(&session, "/webauthn/authenticators"), Some(json!({
                    "protocol": protocol, "transport": transport, "has_resident_key": !no_resident_key,
                    "has_user_verification": !no_user_verification, "is_user_verified": !no_user_verification,
                }))).await?,
                "list" => client.request_json("GET", &at(&session, "/webauthn/authenticators"), None).await?,
                "credentials" => client.request_json("GET", &auth_path(&need_id()?, "/credentials"), None).await?,
                "remove-credential" => {
                    let cid = credential_id.ok_or_else(|| anyhow!("give --credential-id"))?;
                    client.request_json("POST", &auth_path(&need_id()?, ""), Some(json!({"op": "remove_credential", "credential_id": cid}))).await?
                }
                "clear" => client.request_json("POST", &auth_path(&need_id()?, ""), Some(json!({"op": "clear_credentials"}))).await?,
                "set-verified" | "unset-verified" => client.request_json("POST", &auth_path(&need_id()?, ""),
                    Some(json!({"op": "set_user_verified", "is_user_verified": op == "set-verified"}))).await?,
                "remove" => client.request_json("POST", &auth_path(&need_id()?, ""), Some(json!({"op": "remove_authenticator"}))).await?,
                other => return Err(anyhow!("unknown authenticator operation `{other}`")),
            }
        }
        BrowserCommand::Close(CloseArgs { session }) => client.request_json("POST", &at(&session, "/close"), None).await?,
    };
    drop(out);
    crate::print_output(cli.json, &value);
    Ok(())
}
