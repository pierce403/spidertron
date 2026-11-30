use serde::Serialize;
use spidertron_node::{NodeConfig, RunningNode};
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::{Manager, State};

#[derive(Debug, Clone, Serialize)]
pub struct NodeConnectionInfo {
    pub api_url: String,
    pub proxy_addr: String,
    pub token: String,
}

struct EmbeddedNodeState {
    connection: NodeConnectionInfo,
    _runtime: Option<tokio::runtime::Runtime>,
    node: Mutex<Option<RunningNode>>,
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

fn default_db_path() -> PathBuf {
    spidertron_core::build_info::default_db_path()
}

fn start_embedded_node(no_auto_update: bool) -> EmbeddedNodeState {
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
            _runtime: None,
            node: Mutex::new(None),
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
        _runtime: Some(rt),
        node: Mutex::new(Some(node)),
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

pub fn run(no_auto_update: bool) {
    #[cfg(target_os = "linux")]
    set_linux_desktop_app_id();

    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let node_state = start_embedded_node(no_auto_update);

    tauri::Builder::default()
        .manage(node_state)
        .invoke_handler(tauri::generate_handler![get_node_connection])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::Destroyed = event {
                let state = window.state::<EmbeddedNodeState>();
                let taken = state.node.lock().ok().and_then(|mut g| g.take());
                if let Some(n) = taken {
                    n.shutdown();
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error running Spidertron desktop app");
}
