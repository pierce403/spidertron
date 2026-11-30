use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, now_ms};
use spidertron_core::http::parse_raw_request;
use spidertron_store::ProjectStore;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const META_OAST_REGISTRY_KEY: &str = "oast_registry_v1";
const MAX_OAST_INTERACTIONS: usize = 2000;
const MAX_OAST_REQ_BYTES: usize = 65536;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OastTokenRecord {
    pub token: String,
    pub project_id: String,
    pub label: String,
    pub callback_url: String,
    pub actor_name: String,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub source_exchange_id: Option<String>,
    #[serde(default)]
    pub check_id: Option<String>,
    #[serde(default)]
    pub insertion_point: Option<String>,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OastInteractionRecord {
    pub id: String,
    pub token: Option<String>,
    pub project_id: Option<String>,
    pub protocol: String,
    pub remote_addr: String,
    pub method: String,
    pub path: String,
    pub host_header: String,
    pub raw_request_base64: String,
    pub raw_request_preview: String,
    /// `correlated` | `expired_token` | `unknown_token`
    pub correlation_status: String,
    pub is_duplicate: bool,
    pub expired: bool,
    pub received_at_ms: i64,
    pub confirmation_note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedOastRegistry {
    #[serde(default)]
    tokens: Vec<OastTokenRecord>,
    #[serde(default)]
    interactions: Vec<OastInteractionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OastStatus {
    pub running: bool,
    pub provider_kind: String,
    pub listen_addr: Option<String>,
    pub public_base_url: Option<String>,
    pub supported_protocols: Vec<String>,
    pub unsupported_protocols: Vec<String>,
    pub total_tokens: usize,
    pub total_interactions: usize,
}

struct RunningListener {
    addr: SocketAddr,
    public_base_url: String,
    shutdown_tx: oneshot::Sender<()>,
}

pub struct OastManager {
    state_mu: Mutex<()>,
    listener: Mutex<Option<RunningListener>>,
}

impl Default for OastManager {
    fn default() -> Self {
        Self::new()
    }
}

impl OastManager {
    pub fn new() -> Self {
        Self {
            state_mu: Mutex::new(()),
            listener: Mutex::new(None),
        }
    }

    fn load_registry(&self, store: &dyn ProjectStore) -> PersistedOastRegistry {
        store
            .get_meta(META_OAST_REGISTRY_KEY)
            .ok()
            .flatten()
            .and_then(|j| serde_json::from_str::<PersistedOastRegistry>(&j).ok())
            .unwrap_or_default()
    }

    fn save_registry(
        &self,
        store: &dyn ProjectStore,
        reg: &PersistedOastRegistry,
    ) -> Result<(), String> {
        let json = serde_json::to_string(reg).map_err(|e| e.to_string())?;
        store
            .set_meta(META_OAST_REGISTRY_KEY, &json)
            .map_err(|e| e.to_string())
    }

    pub fn status(&self, store: &dyn ProjectStore) -> OastStatus {
        let reg = {
            let _g = self.state_mu.lock().unwrap();
            self.load_registry(store)
        };
        let guard = self.listener.lock().unwrap();
        let (running, listen_addr, public_base_url) = match guard.as_ref() {
            Some(l) => (true, Some(l.addr.to_string()), Some(l.public_base_url.clone())),
            None => (false, None, None),
        };
        OastStatus {
            running,
            provider_kind: "local_http_callback".into(),
            listen_addr,
            public_base_url,
            supported_protocols: vec!["http".into()],
            unsupported_protocols: vec!["dns".into(), "https_wildcard".into(), "smtp".into()],
            total_tokens: reg.tokens.len(),
            total_interactions: reg.interactions.len(),
        }
    }

    pub async fn start_listener(
        self: &Arc<Self>,
        store: Arc<dyn ProjectStore>,
        bind_addr: &str,
        public_base_url: Option<String>,
    ) -> Result<OastStatus, String> {
        // Stop existing listener if already running
        self.stop_listener();

        let tcp = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("failed to bind OAST callback listener on {bind_addr}: {e}"))?;
        let local_addr = tcp.local_addr().map_err(|e| e.to_string())?;
        let pub_url = public_base_url
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("http://{local_addr}"))
            .trim_end_matches('/')
            .to_string();

        let (tx, mut rx) = oneshot::channel::<()>();
        {
            let mut guard = self.listener.lock().unwrap();
            *guard = Some(RunningListener {
                addr: local_addr,
                public_base_url: pub_url.clone(),
                shutdown_tx: tx,
            });
        }

        let mgr = Arc::clone(self);
        let store_bg = Arc::clone(&store);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accept_res = tcp.accept() => {
                        let Ok((mut sock, peer)) = accept_res else { break; };
                        let store_c = Arc::clone(&store_bg);
                        let mgr_c = Arc::clone(&mgr);
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; MAX_OAST_REQ_BYTES];
                            let n = match tokio::time::timeout(
                                std::time::Duration::from_secs(3),
                                sock.read(&mut buf),
                            ).await {
                                Ok(Ok(n)) if n > 0 => n,
                                _ => return,
                            };
                            let raw = buf[..n].to_vec();
                            let _ = mgr_c.record_http_callback(store_c.as_ref(), peer, &raw);
                            let _ = sock.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            ).await;
                        });
                    }
                }
            }
        });

        Ok(self.status(store.as_ref()))
    }

    pub fn stop_listener(&self) {
        let mut guard = self.listener.lock().unwrap();
        if let Some(l) = guard.take() {
            let _ = l.shutdown_tx.send(());
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn generate_token(
        &self,
        store: &dyn ProjectStore,
        project_id: &str,
        label: &str,
        actor_name: &str,
        task_id: Option<String>,
        source_exchange_id: Option<String>,
        check_id: Option<String>,
        insertion_point: Option<String>,
        ttl_secs: i64,
    ) -> Result<OastTokenRecord, String> {
        let base_url = {
            let guard = self.listener.lock().unwrap();
            guard
                .as_ref()
                .map(|l| l.public_base_url.clone())
                .unwrap_or_else(|| "http://127.0.0.1:0".into())
        };
        let tok = format!("oast{}", &new_id().replace('-', "")[..20]);
        let now = now_ms();
        let exp = now.saturating_add(ttl_secs.saturating_mul(1000));
        let rec = OastTokenRecord {
            token: tok.clone(),
            project_id: project_id.to_string(),
            label: if label.trim().is_empty() {
                "manual-callback".into()
            } else {
                label.trim().to_string()
            },
            callback_url: format!("{base_url}/{tok}"),
            actor_name: actor_name.to_string(),
            task_id,
            source_exchange_id,
            check_id,
            insertion_point,
            created_at_ms: now,
            expires_at_ms: exp,
        };
        let _g = self.state_mu.lock().unwrap();
        let mut reg = self.load_registry(store);
        reg.tokens.push(rec.clone());
        self.save_registry(store, &reg)?;
        Ok(rec)
    }

    pub fn list_project_tokens(
        &self,
        store: &dyn ProjectStore,
        project_id: &str,
    ) -> Vec<OastTokenRecord> {
        let _g = self.state_mu.lock().unwrap();
        self.load_registry(store)
            .tokens
            .into_iter()
            .filter(|t| t.project_id == project_id)
            .collect()
    }

    pub fn list_project_interactions(
        &self,
        store: &dyn ProjectStore,
        project_id: &str,
        token_filter: Option<&str>,
    ) -> Vec<OastInteractionRecord> {
        let _g = self.state_mu.lock().unwrap();
        self.load_registry(store)
            .interactions
            .into_iter()
            .filter(|i| i.project_id.as_deref() == Some(project_id))
            .filter(|i| match token_filter {
                Some(tf) if !tf.trim().is_empty() => i.token.as_deref() == Some(tf.trim()),
                _ => true,
            })
            .collect()
    }

    /// Parse an incoming raw HTTP callback request, correlate it against persisted tokens,
    /// record duplicate & expiry metadata, and persist to `ProjectStore` for restart safety.
    pub fn record_http_callback(
        &self,
        store: &dyn ProjectStore,
        peer: SocketAddr,
        raw: &[u8],
    ) -> Result<OastInteractionRecord, String> {
        let parsed = parse_raw_request(raw).ok();
        let method = parsed
            .as_ref()
            .map(|p| p.method.clone())
            .unwrap_or_else(|| "RAW".into());
        let path = parsed
            .as_ref()
            .map(|p| {
                if p.query.is_empty() {
                    p.path.clone()
                } else {
                    format!("{}?{}", p.path, p.query)
                }
            })
            .unwrap_or_else(|| "/".into());
        let host_header = parsed
            .as_ref()
            .and_then(|p| {
                p.headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case("host"))
                    .map(|h| h.value.clone())
            })
            .unwrap_or_default();

        let now = now_ms();
        let _g = self.state_mu.lock().unwrap();
        let mut reg = self.load_registry(store);

        // Match any persisted token appearing in path, query, or Host subdomain
        let matched_token = reg
            .tokens
            .iter()
            .find(|t| path.contains(&t.token) || host_header.contains(&t.token))
            .cloned();

        let (token_opt, project_opt, expired, status, is_duplicate) = match matched_token {
            Some(tok) => {
                let is_exp = now > tok.expires_at_ms;
                let dup = reg
                    .interactions
                    .iter()
                    .any(|i| i.token.as_deref() == Some(tok.token.as_str()));
                let st = if is_exp {
                    "expired_token".to_string()
                } else {
                    "correlated".to_string()
                };
                (Some(tok.token), Some(tok.project_id), is_exp, st, dup)
            }
            None => (None, None, false, "unknown_token".to_string(), false),
        };

        let rec = OastInteractionRecord {
            id: new_id(),
            token: token_opt,
            project_id: project_opt,
            protocol: "http".into(),
            remote_addr: peer.to_string(),
            method,
            path,
            host_header,
            raw_request_base64: STANDARD.encode(raw),
            raw_request_preview: String::from_utf8_lossy(&raw[..raw.len().min(2048)]).to_string(),
            correlation_status: status,
            is_duplicate,
            expired,
            received_at_ms: now,
            confirmation_note:
                "Observed HTTP callback interaction only; verify trigger lineage and impact before confirming a vulnerability."
                    .into(),
        };

        reg.interactions.push(rec.clone());
        if reg.interactions.len() > MAX_OAST_INTERACTIONS {
            let excess = reg.interactions.len() - MAX_OAST_INTERACTIONS;
            reg.interactions.drain(..excess);
        }
        self.save_registry(store, &reg)?;
        Ok(rec)
    }
}
