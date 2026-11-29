use crate::api::build_router;
use crate::identity::{NodeIdentity, PeerLayerStatus};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution};
use spidertron_proxy::{
    AutomateRunner, CertificateAuthority, InterceptController, NodeEvent, ProxyContext,
    ProxyServer, WsActiveRegistry,
};
use spidertron_store::{open_store, ActionRecord, ProjectStore, SqliteStore, StorageConfig};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tracing::info;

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
        }
    }
}

pub struct NodeRuntime {
    pub store: Arc<dyn ProjectStore>,
    pub proxy_ctx: Arc<ProxyContext>,
    pub automate: Arc<AutomateRunner>,
    pub identity: NodeIdentity,
    pub peer_status: PeerLayerStatus,
    pub auth_token: Option<String>,
    pub proxy_listen_addr: RwLock<String>,
}

impl NodeRuntime {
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
        });

        let proxy_server = ProxyServer::start(&config.proxy_addr, Arc::clone(&proxy_ctx)).await?;
        let proxy_addr = proxy_server.local_addr();

        let runtime = Arc::new(NodeRuntime {
            store,
            proxy_ctx,
            automate: Arc::new(AutomateRunner::new()),
            identity,
            peer_status: PeerLayerStatus::default(),
            auth_token: config.auth_token.clone(),
            proxy_listen_addr: RwLock::new(proxy_addr.to_string()),
        });

        let app = build_router(Arc::clone(&runtime));
        let api_listener = TcpListener::bind(&config.api_addr).await?;
        let api_addr = api_listener.local_addr()?;
        let (api_shutdown, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        info!(
            "spidertrond ready | node_id={} | api=http://{} | proxy=http://{} | project={}",
            runtime.identity.node_id, api_addr, proxy_addr, default_project.name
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
        })
    }

    pub fn shutdown(mut self) {
        if let Some(p) = self.proxy_server.take() {
            p.shutdown();
        }
        if let Some(tx) = self.api_shutdown.take() {
            let _ = tx.send(());
        }
    }
}
