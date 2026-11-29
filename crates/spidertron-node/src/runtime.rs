use crate::api::build_router;
use crate::identity::{NodeIdentity, PeerLayerStatus};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution};
use spidertron_core::routing::ListenerSpec;
use spidertron_core::updater::{
    self, ApplyOutcome, CheckOutcome, UpdateEvent, UpdatePhase, UpdateStatusSnapshot,
};
use spidertron_proxy::{
    AutomateRunner, CertificateAuthority, InterceptController, NodeEvent, ProxyContext,
    ProxyServer, QuickScanRunner, WireReadLimits, WsActiveRegistry,
};
use spidertron_store::{open_store, ActionRecord, ProjectStore, SqliteStore, StorageConfig};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio::task::AbortHandle;
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub api_addr: String,
    pub proxy_addr: String,
    pub db_path: Option<PathBuf>,
    /// Optional PostgreSQL connection string (`postgres://...`); takes precedence over `db_path`.
    pub database_url: Option<String>,
    pub auth_token: Option<String>,
    pub upstream_proxy: Option<String>,
    pub default_project_name: String,
    /// Explicitly disable background automatic update checks even if `.spidertron-auto-update` exists.
    pub no_auto_update: bool,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            api_addr: "127.0.0.1:8443".into(),
            proxy_addr: "127.0.0.1:8080".into(),
            db_path: None,
            database_url: None,
            auth_token: None,
            upstream_proxy: None,
            default_project_name: "default".into(),
            no_auto_update: true,
        }
    }
}

pub struct NodeRuntime {
    pub store: Arc<dyn ProjectStore>,
    pub proxy_ctx: Arc<ProxyContext>,
    pub automate: Arc<AutomateRunner>,
    pub quickscan: Arc<QuickScanRunner>,
    pub identity: NodeIdentity,
    pub peer_status: PeerLayerStatus,
    pub auth_token: Option<String>,
    pub proxy_listen_addr: RwLock<String>,
    pub extra_listeners: Mutex<HashMap<String, ProxyServer>>,
    pub update_status: RwLock<UpdateStatusSnapshot>,
    pub update_target_exe: Option<PathBuf>,
    update_mutex: Arc<tokio::sync::Mutex<()>>,
}

impl NodeRuntime {
    pub fn list_listeners(&self) -> Vec<ListenerSpec> {
        let mut out = vec![ListenerSpec {
            id: "primary".to_string(),
            name: "Primary Proxy".to_string(),
            listen_addr: self.proxy_listen_addr.read().unwrap().clone(),
            invisible_mode: false,
            redirect_host: None,
            redirect_port: None,
            redirect_tls: None,
        }];
        if let Ok(map) = self.extra_listeners.lock() {
            let mut extras: Vec<ListenerSpec> =
                map.values().map(|srv| srv.spec().clone()).collect();
            extras.sort_by(|a, b| a.id.cmp(&b.id));
            out.extend(extras);
        }
        out
    }

    pub async fn add_listener(&self, mut spec: ListenerSpec) -> Result<ListenerSpec, String> {
        if spec.id.trim().is_empty() {
            spec.id = new_id();
        }
        if spec.id == "primary" {
            return Err("listener id 'primary' is reserved".to_string());
        }
        if spec.name.trim().is_empty() {
            spec.name = format!("Listener {}", spec.listen_addr);
        }
        let srv = ProxyServer::start_with_spec(spec, Arc::clone(&self.proxy_ctx))
            .await
            .map_err(|e| format!("failed to bind listener: {e}"))?;
        let active_spec = srv.spec().clone();
        let mut map = self.extra_listeners.lock().unwrap();
        if let Some(prev) = map.insert(active_spec.id.clone(), srv) {
            prev.shutdown();
        }
        Ok(active_spec)
    }

    pub fn remove_listener(&self, id: &str) -> Result<(), String> {
        if id == "primary" {
            return Err("cannot remove primary listener".to_string());
        }
        let mut map = self.extra_listeners.lock().unwrap();
        match map.remove(id) {
            Some(srv) => {
                srv.shutdown();
                Ok(())
            }
            None => Err(format!("listener '{id}' not found")),
        }
    }

    pub fn shutdown_extra_listeners(&self) {
        if let Ok(mut map) = self.extra_listeners.lock() {
            for (_, srv) in map.drain() {
                srv.shutdown();
            }
        }
    }
    pub fn update_snapshot(&self) -> UpdateStatusSnapshot {
        self.update_status.read().unwrap().clone()
    }

    pub async fn run_update_check(self: &Arc<Self>) -> UpdateStatusSnapshot {
        let _guard = self.update_mutex.lock().await;
        let Some(target) = self.update_target_exe.clone() else {
            let mut st = self.update_status.write().unwrap();
            st.phase = UpdatePhase::Error;
            st.message = "Unable to locate current executable path for update check.".into();
            st.last_checked_ms = Some(now_ms());
            return st.clone();
        };

        {
            let mut st = self.update_status.write().unwrap();
            st.phase = UpdatePhase::Checking;
            st.received_bytes = 0;
            st.total_bytes = None;
            st.message = "Checking GitHub releases...".into();
        }

        let res = tokio::task::spawn_blocking(move || updater::check_for_updates(&target)).await;
        let mut st = self.update_status.write().unwrap();
        st.last_checked_ms = Some(now_ms());
        st.received_bytes = 0;
        st.total_bytes = None;
        match res {
            Ok(Ok(CheckOutcome::UpToDate { current_version })) => {
                st.phase = UpdatePhase::UpToDate;
                st.latest_version = Some(current_version.clone());
                st.message = format!("Spidertron {current_version} is up to date.");
            }
            Ok(Ok(CheckOutcome::UpdateAvailable {
                current_version,
                latest_version,
                ..
            })) => {
                st.phase = UpdatePhase::UpdateAvailable;
                st.latest_version = Some(latest_version.clone());
                st.message = format!(
                    "Update available: v{latest_version} (running v{current_version})."
                );
            }
            Ok(Ok(CheckOutcome::AlreadyInstalledPendingRestart {
                running_version,
                installed_version,
            })) => {
                st.phase = UpdatePhase::InstalledRestartRequired;
                st.latest_version = Some(installed_version.clone());
                st.installed_version = Some(installed_version.clone());
                st.message = format!(
                    "Installed v{installed_version} on disk (running v{running_version}). Restart Spidertron to use the new build."
                );
            }
            Ok(Err(err)) => {
                st.phase = UpdatePhase::Error;
                st.message = err;
            }
            Err(join_err) => {
                st.phase = UpdatePhase::Error;
                st.message = format!("Update check worker failed: {join_err}");
            }
        }
        st.clone()
    }

    pub async fn run_update_apply(self: &Arc<Self>) -> UpdateStatusSnapshot {
        let _guard = self.update_mutex.lock().await;
        let Some(target) = self.update_target_exe.clone() else {
            let mut st = self.update_status.write().unwrap();
            st.phase = UpdatePhase::Error;
            st.message = "Unable to locate current executable path for self-update.".into();
            st.last_checked_ms = Some(now_ms());
            return st.clone();
        };

        {
            let mut st = self.update_status.write().unwrap();
            st.phase = UpdatePhase::Checking;
            st.received_bytes = 0;
            st.total_bytes = None;
            st.message = "Checking GitHub releases...".into();
        }

        let rt_progress = Arc::clone(self);
        let res = tokio::task::spawn_blocking(move || {
            updater::apply_update_with_progress(&target, &mut |ev| {
                let mut st = rt_progress.update_status.write().unwrap();
                match ev {
                    UpdateEvent::Status(msg) => {
                        if msg.starts_with("Verifying") {
                            st.phase = UpdatePhase::Verifying;
                        } else if msg.starts_with("Downloading") {
                            st.phase = UpdatePhase::Downloading;
                        } else {
                            st.phase = UpdatePhase::Checking;
                        }
                        st.message = msg.to_string();
                    }
                    UpdateEvent::Download { received, total } => {
                        st.phase = UpdatePhase::Downloading;
                        st.received_bytes = received;
                        st.total_bytes = total;
                    }
                }
            })
        })
        .await;

        let mut st = self.update_status.write().unwrap();
        st.last_checked_ms = Some(now_ms());
        st.received_bytes = 0;
        st.total_bytes = None;
        match res {
            Ok(Ok(ApplyOutcome::UpToDate { current_version })) => {
                st.phase = UpdatePhase::UpToDate;
                st.latest_version = Some(current_version.clone());
                st.message = format!("Spidertron {current_version} is up to date.");
            }
            Ok(Ok(ApplyOutcome::Installed {
                previous_version,
                installed_version,
            })) => {
                st.phase = UpdatePhase::InstalledRestartRequired;
                st.latest_version = Some(installed_version.clone());
                st.installed_version = Some(installed_version.clone());
                st.message = format!(
                    "Installed v{installed_version} (was v{previous_version}). Restart Spidertron to use the new build."
                );
            }
            Ok(Ok(ApplyOutcome::AlreadyInstalledPendingRestart {
                running_version,
                installed_version,
            })) => {
                st.phase = UpdatePhase::InstalledRestartRequired;
                st.latest_version = Some(installed_version.clone());
                st.installed_version = Some(installed_version.clone());
                st.message = format!(
                    "Installed v{installed_version} on disk (running v{running_version}). Restart Spidertron to use the new build."
                );
            }
            Ok(Err(err)) => {
                st.phase = UpdatePhase::Error;
                st.message = err;
            }
            Err(join_err) => {
                st.phase = UpdatePhase::Error;
                st.message = format!("Update installer worker failed: {join_err}");
            }
        }
        st.clone()
    }

    pub fn record_action(
        &self,
        project_id: &str,
        attribution: &ActorAttribution,
        action_type: &str,
        target_type: &str,
        target_id: &str,
        summary: impl Into<String>,
        details: serde_json::Value,
    ) {
        let action = ActionRecord {
            id: new_id(),
            project_id: project_id.to_string(),
            actor_name: attribution.actor_name.clone(),
            actor_kind: attribution.actor_kind.clone(),
            action_type: action_type.to_string(),
            task_id: attribution.task_id.clone(),
            target_type: target_type.to_string(),
            target_id: target_id.to_string(),
            summary: summary.into(),
            details,
            created_at_ms: now_ms(),
        };
        if let Ok(saved) = self.store.record_action(&action) {
            let _ = self.proxy_ctx.events.send(NodeEvent::ActionRecorded(saved));
        }
    }
}

pub struct RunningNode {
    pub runtime: Arc<NodeRuntime>,
    pub api_addr: SocketAddr,
    pub proxy_addr: SocketAddr,
    proxy_server: Option<ProxyServer>,
    api_shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    updater_task: Option<AbortHandle>,
}

impl RunningNode {
    pub async fn start(config: NodeConfig) -> anyhow::Result<Self> {
        let store: Arc<dyn ProjectStore> = if let Some(ref url) = config.database_url {
            open_store(&StorageConfig::Postgres {
                database_url: url.clone(),
            })?
        } else {
            match &config.db_path {
                Some(path) => open_store(&StorageConfig::sqlite(path.clone()))?,
                None => Arc::new(SqliteStore::open_in_memory()?),
            }
        };

        let identity = NodeIdentity::load_or_create(store.as_ref())
            .map_err(|e| anyhow::anyhow!("node identity error: {e}"))?;
        let ca = Arc::new(
            CertificateAuthority::load_or_create(store.as_ref())
                .map_err(|e| anyhow::anyhow!("CA init error: {e}"))?,
        );

        let default_project = match store.get_project_by_name(&config.default_project_name)? {
            Some(p) => p,
            None => store.create_project(
                &config.default_project_name,
                "Default local Spidertron project",
                "spidertrond",
            )?,
        };

        let (events, _) = broadcast::channel::<NodeEvent>(1024);
        let intercept = Arc::new(InterceptController::new(events.clone()));
        let proxy_ctx = Arc::new(ProxyContext {
            store: Arc::clone(&store),
            ca,
            intercept,
            events,
            ws_registry: Arc::new(WsActiveRegistry::default()),
            active_project_id: RwLock::new(default_project.id.clone()),
            active_task_id: RwLock::new(None),
            default_actor_name: RwLock::new("browser".into()),
            upstream_proxy: RwLock::new(config.upstream_proxy.clone()),
            wire_limits: RwLock::new(WireReadLimits::default()),
        });

        // Sync optional node-level fallback upstream proxy to store so Replay/Fuzz/Quickscan/Scanner
        // honor the exact same route contract as ProxyServer.
        let _ = store.set_meta(
            "node_fallback_upstream_proxy",
            config.upstream_proxy.as_deref().unwrap_or(""),
        );

        let proxy_server = ProxyServer::start(&config.proxy_addr, Arc::clone(&proxy_ctx)).await?;
        let proxy_addr = proxy_server.local_addr();

        let current_exe = std::env::current_exe().ok();
        let auto_update_enabled = current_exe
            .as_deref()
            .map(|p| updater::automatic_enabled(p, config.no_auto_update))
            .unwrap_or(false);

        let automate = Arc::new(AutomateRunner::new());
        let quickscan = Arc::new(QuickScanRunner::new());

        // PAR-10 restart recovery: never label interrupted jobs as completed and never silently
        // re-dispatch state-changing work on startup.
        let recovered_fuzz = AutomateRunner::recover_interrupted_jobs(store.as_ref());
        let recovered_qs = quickscan.load_and_recover(store.as_ref());
        if recovered_fuzz > 0 || recovered_qs > 0 {
            warn!(
                "recovered interrupted jobs after restart | fuzz={} | quickscan={}",
                recovered_fuzz, recovered_qs
            );
        }

        let runtime = Arc::new(NodeRuntime {
            store,
            proxy_ctx,
            automate,
            quickscan,
            identity,
            peer_status: PeerLayerStatus::default(),
            auth_token: config.auth_token.clone(),
            proxy_listen_addr: RwLock::new(proxy_addr.to_string()),
            extra_listeners: Mutex::new(HashMap::new()),
            update_status: RwLock::new(UpdateStatusSnapshot::initial(auto_update_enabled)),
            update_target_exe: current_exe,
            update_mutex: Arc::new(tokio::sync::Mutex::new(())),
        });

        let updater_task = if auto_update_enabled {
            let rt_bg = Arc::clone(&runtime);
            let handle = tokio::spawn(async move {
                // Check shortly after launch, then once every 24 hours while running.
                tokio::time::sleep(Duration::from_secs(5)).await;
                loop {
                    let snap = rt_bg.run_update_apply().await;
                    if snap.phase == UpdatePhase::Error {
                        warn!("automatic update check failed: {}", snap.message);
                    } else if snap.phase == UpdatePhase::InstalledRestartRequired {
                        info!("automatic update ready: {}", snap.message);
                    }
                    tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
                }
            });
            Some(handle.abort_handle())
        } else {
            None
        };

        let app = build_router(Arc::clone(&runtime));
        let api_listener = TcpListener::bind(&config.api_addr).await?;
        let api_addr = api_listener.local_addr()?;
        let (api_shutdown, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        info!(
            "spidertrond ready | node_id={} | api=http://{} | proxy=http://{} | project={} | auto_update={}",
            runtime.identity.node_id, api_addr, proxy_addr, default_project.name, auto_update_enabled
        );

        tokio::spawn(async move {
            let server = axum::serve(api_listener, app).with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            });
            if let Err(err) = server.await {
                tracing::error!("control API server error: {err}");
            }
        });

        Ok(Self {
            runtime,
            api_addr,
            proxy_addr,
            proxy_server: Some(proxy_server),
            api_shutdown: Some(api_shutdown),
            updater_task,
        })
    }

    pub fn shutdown(mut self) {
        self.runtime.shutdown_extra_listeners();
        if let Some(h) = self.updater_task.take() {
            h.abort();
        }
        if let Some(p) = self.proxy_server.take() {
            p.shutdown();
        }
        if let Some(tx) = self.api_shutdown.take() {
            let _ = tx.send(());
        }
    }
}
