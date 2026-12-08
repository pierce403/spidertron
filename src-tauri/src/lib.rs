mod browser;

use serde::Serialize;
use spidertron_node::{NodeConfig, RunningNode};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{AppHandle, Manager, State};

#[derive(Debug, Clone, Serialize)]
pub struct NodeConnectionInfo {
    pub api_url: String,
    pub proxy_addr: String,
    pub token: String,
}

type EmbeddedNodeCell = Arc<Mutex<Option<(RunningNode, tokio::runtime::Runtime)>>>;

struct EmbeddedNodeState {
    connection: NodeConnectionInfo,
    embedded: EmbeddedNodeCell,
    launch_exe: Option<PathBuf>,
    launch_args: Vec<String>,
    restarting: Arc<AtomicBool>,
}

fn shutdown_embedded(cell: &EmbeddedNodeCell) {
    let taken = cell.lock().ok().and_then(|mut g| g.take());
    if let Some((node, rt)) = taken {
        node.shutdown();
        rt.shutdown_timeout(Duration::from_secs(2));
    }
}

fn schedule_desktop_restart(
    app: AppHandle,
    embedded: EmbeddedNodeCell,
    launch_exe: Option<PathBuf>,
    launch_args: Vec<String>,
    restarting: Arc<AtomicBool>,
) -> Result<(), String> {
    let exe = spidertron_core::updater::resolve_restart_executable(launch_exe.as_deref())?;
    if restarting.swap(true, Ordering::SeqCst) {
        return Ok(());
    }

    tracing::info!("scheduling spidertron-desktop restart -> {}", exe.display());
    let pid = std::process::id();
    std::thread::Builder::new()
        .name("spidertron-restart".into())
        .spawn(move || {
            // Allow the IPC or HTTP response to reach the webview before shutting down.
            std::thread::sleep(Duration::from_millis(120));
            shutdown_embedded(&embedded);

            let spawn_res = Command::new(&exe)
                .arg("--wait-pid")
                .arg(pid.to_string())
                .args(&launch_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();

            match spawn_res {
                Ok(_) => {
                    app.exit(0);
                }
                Err(err) => {
                    tracing::error!(
                        "failed to spawn updated spidertron-desktop ({}): {err}",
                        exe.display()
                    );
                    restarting.store(false, Ordering::SeqCst);
                }
            }
        })
        .map_err(|e| format!("Failed spawning restart helper thread: {e}"))?;

    Ok(())
}

#[tauri::command]
fn get_node_connection(state: State<'_, EmbeddedNodeState>) -> NodeConnectionInfo {
    tracing::info!(
        "desktop webview connected via IPC -> api={} proxy={}",
        state.connection.api_url,
        state.connection.proxy_addr
    );
    state.connection.clone()
}

#[tauri::command]
fn restart_app(app: AppHandle, state: State<'_, EmbeddedNodeState>) -> Result<(), String> {
    schedule_desktop_restart(
        app,
        Arc::clone(&state.embedded),
        state.launch_exe.clone(),
        state.launch_args.clone(),
        Arc::clone(&state.restarting),
    )
}

fn default_db_path() -> PathBuf {
    spidertron_core::build_info::default_db_path()
}

/// The embedded node publishes a discovery record so `spidertron` finds it on whatever
/// ports it ended up with. The record holds no token.
fn desktop_discovery() -> spidertron_core::node_discovery::DiscoveryConfig {
    spidertron_core::node_discovery::DiscoveryConfig {
        dir: spidertron_core::node_discovery::default_nodes_dir(),
        kind: spidertron_core::node_discovery::NodeKind::Desktop,
    }
}

fn start_embedded_node(
    no_auto_update: bool,
    launch_exe: Option<PathBuf>,
    launch_args: Vec<String>,
) -> EmbeddedNodeState {
    // Allow attaching to an external spidertrond daemon via SPIDERTRON_API_URL
    if let Ok(external_url) = std::env::var("SPIDERTRON_API_URL") {
        let token = std::env::var("SPIDERTRON_TOKEN").unwrap_or_default();
        return EmbeddedNodeState {
            connection: NodeConnectionInfo {
                api_url: external_url,
                proxy_addr: std::env::var("SPIDERTRON_PROXY_ADDR")
                    .unwrap_or_else(|_| "127.0.0.1:8080".into()),
                token,
            },
            embedded: Arc::new(Mutex::new(None)),
            launch_exe,
            launch_args,
            restarting: Arc::new(AtomicBool::new(false)),
        };
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
        .expect("failed to start Tokio runtime for embedded spidertrond");

    let token = std::env::var("SPIDERTRON_TOKEN")
        .unwrap_or_else(|_| spidertron_core::attribution::new_id());
    let db_path = std::env::var("SPIDERTRON_DB")
        .map(PathBuf::from)
        .unwrap_or_else(|_| default_db_path());

    let token_for_node = token.clone();
    let node = rt
        .block_on(rt.spawn(async move {
            let database_url = std::env::var("SPIDERTRON_DATABASE_URL").ok();
            let primary = NodeConfig {
                api_addr: "127.0.0.1:8443".into(),
                proxy_addr: "127.0.0.1:8080".into(),
                db_path: Some(db_path.clone()),
                database_url: database_url.clone(),
                auth_token: Some(token_for_node.clone()),
                upstream_proxy: std::env::var("SPIDERTRON_UPSTREAM_PROXY").ok(),
                default_project_name: "default".into(),
                no_auto_update,
                discovery: Some(desktop_discovery()),
            };
            match RunningNode::start(primary).await {
                Ok(n) => n,
                Err(err) => {
                    // Fall back to ephemeral localhost ports if 8443/8080 are already in use
                    tracing::warn!(
                        "primary bind (127.0.0.1:8443 / 127.0.0.1:8080) unavailable ({err}); falling back to ephemeral localhost ports"
                    );
                    let fallback = NodeConfig {
                        api_addr: "127.0.0.1:0".into(),
                        proxy_addr: "127.0.0.1:0".into(),
                        db_path: Some(db_path),
                        database_url,
                        auth_token: Some(token_for_node),
                        upstream_proxy: std::env::var("SPIDERTRON_UPSTREAM_PROXY").ok(),
                        default_project_name: "default".into(),
                        no_auto_update,
                        discovery: Some(desktop_discovery()),
                    };
                    RunningNode::start(fallback)
                        .await
                        .expect("failed to start embedded Spidertron local node")
                }
            }
        }))
        .expect("embedded spidertrond startup task panicked");

    let connection = NodeConnectionInfo {
        api_url: format!("http://{}", node.api_addr),
        proxy_addr: node.proxy_addr.to_string(),
        token,
    };

    EmbeddedNodeState {
        connection,
        embedded: Arc::new(Mutex::new(Some((node, rt)))),
        launch_exe,
        launch_args,
        restarting: Arc::new(AtomicBool::new(false)),
    }
}

#[cfg(target_os = "linux")]
fn set_linux_desktop_app_id() {
    extern "C" {
        fn g_set_prgname(prgname: *const std::ffi::c_char);
    }
    // Match `identifier` in tauri.conf.json and `org.spidertron.Spidertron.desktop`
    // so Wayland `xdg_toplevel.set_app_id`, GNOME `gtk_surface1`, and X11 `WM_CLASS`
    // all advertise the exact same reverse-DNS desktop ID.
    const APP_ID: &std::ffi::CStr = c"org.spidertron.Spidertron";
    // SAFETY: APP_ID is a valid static NUL-terminated UTF-8 string and this runs
    // on the main thread before GTK initializes.
    unsafe {
        g_set_prgname(APP_ID.as_ptr());
    }
}

pub fn run(no_auto_update: bool, launch_exe: Option<PathBuf>, launch_args: Vec<String>) {
    #[cfg(target_os = "linux")]
    set_linux_desktop_app_id();

    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let node_state = start_embedded_node(no_auto_update, launch_exe, launch_args);

    tauri::Builder::default()
        .manage(node_state)
        .setup(|app| {
            let state = app.state::<EmbeddedNodeState>();
            if let Ok(guard) = state.embedded.lock() {
                if let Some((ref node, _)) = *guard {
                    let handle = app.handle().clone();
                    let embedded = Arc::clone(&state.embedded);
                    let exe = state.launch_exe.clone();
                    let args = state.launch_args.clone();
                    let restarting = Arc::clone(&state.restarting);
                    node.runtime.set_restart_hook(move || {
                        schedule_desktop_restart(
                            handle.clone(),
                            Arc::clone(&embedded),
                            exe.clone(),
                            args.clone(),
                            Arc::clone(&restarting),
                        )
                    });
                }
            }
            // `--browser [URL]` opens a browser window at startup.
            if let Ok(url) = std::env::var("SPIDERTRON_OPEN_BROWSER") {
                let handle = app.handle().clone();
                let proxy_addr = state.connection.proxy_addr.clone();
                std::thread::spawn(move || {
                    if let Err(err) = browser::open(&handle, &proxy_addr, Some(&url)) {
                        tracing::error!("could not open the embedded browser: {err}");
                    }
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_node_connection,
            restart_app,
            browser::open_browser,
            browser::browser_navigate,
            browser::browser_back,
            browser::browser_forward,
            browser::browser_reload,
            browser::browser_stop,
            browser::browser_devtools
        ])
        .on_window_event(|window, event| {
            // Browser windows come and go; only the main window owns the node.
            if window.label() != "main" {
                return;
            }
            if let tauri::WindowEvent::Destroyed = event {
                let state = window.state::<EmbeddedNodeState>();
                shutdown_embedded(&state.embedded);
            }
        })
        .run(tauri::generate_context!())
        .expect("error running Spidertron desktop app");
}
