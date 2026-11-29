use crate::events::NodeEvent;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution};
use spidertron_core::http::recalculate_content_length;
use spidertron_core::httpql::QueueOverflowAction;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::{broadcast, oneshot};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InterceptKind {
    HttpRequest,
    HttpResponse,
    WsFrame,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingInterceptView {
    pub id: String,
    pub project_id: String,
    pub kind: InterceptKind,
    pub host: String,
    pub port: u16,
    pub scheme: String,
    pub method: String,
    pub path: String,
    pub raw_text: String,
    pub raw_base64: String,
    pub actor_name: String,
    pub task_id: Option<String>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone)]
pub enum InterceptDecision {
    Forward {
        raw: Vec<u8>,
        modified: bool,
    },
    Drop,
}

struct PendingEntry {
    view: PendingInterceptView,
    original_raw: Vec<u8>,
    responder: oneshot::Sender<InterceptDecision>,
}

pub struct InterceptController {
    enabled: AtomicBool,
    intercept_responses: AtomicBool,
    scope_only: AtomicBool,
    max_queue_len: AtomicUsize,
    timeout_secs: AtomicU64,
    overflow_drop: AtomicBool,
    pending: Mutex<HashMap<String, PendingEntry>>,
    events: broadcast::Sender<NodeEvent>,
}

impl InterceptController {
    pub fn new(events: broadcast::Sender<NodeEvent>) -> Self {
        Self {
            enabled: AtomicBool::new(false),
            intercept_responses: AtomicBool::new(false),
            scope_only: AtomicBool::new(false),
            max_queue_len: AtomicUsize::new(128),
            timeout_secs: AtomicU64::new(0),
            overflow_drop: AtomicBool::new(false),
            pending: Mutex::new(HashMap::new()),
            events,
        }
    }

    pub fn set_queue_policy(
        &self,
        max_queue_len: usize,
        timeout_secs: u64,
        overflow_action: QueueOverflowAction,
    ) {
        self.max_queue_len.store(max_queue_len.clamp(1, 4096), Ordering::SeqCst);
        self.timeout_secs.store(timeout_secs, Ordering::SeqCst);
        self.overflow_drop.store(
            overflow_action == QueueOverflowAction::AutoDrop,
            Ordering::SeqCst,
        );
    }

    pub fn max_queue_len(&self) -> usize {
        self.max_queue_len.load(Ordering::SeqCst)
    }

    pub fn timeout_secs(&self) -> u64 {
        self.timeout_secs.load(Ordering::SeqCst)
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    pub fn intercept_responses(&self) -> bool {
        self.intercept_responses.load(Ordering::SeqCst)
    }

    pub fn scope_only(&self) -> bool {
        self.scope_only.load(Ordering::SeqCst)
    }

    /// Toggle live interception on or off. When toggled off, all held items are drained and forwarded cleanly.
    pub fn set_config(&self, enabled: bool, intercept_responses: Option<bool>, scope_only: Option<bool>) {
        if let Some(r) = intercept_responses {
            self.intercept_responses.store(r, Ordering::SeqCst);
        }
        if let Some(s) = scope_only {
            self.scope_only.store(s, Ordering::SeqCst);
        }
        self.enabled.store(enabled, Ordering::SeqCst);
        let _ = self.events.send(NodeEvent::InterceptStateChanged { enabled });

        if !enabled {
            self.drain_and_forward_all();
        }
    }

    pub fn drain_and_forward_all(&self) {
        let entries: Vec<PendingEntry> = {
            let mut guard = self.pending.lock().unwrap();
            guard.drain().map(|(_, v)| v).collect()
        };
        for entry in entries {
            let id = entry.view.id.clone();
            let _ = entry.responder.send(InterceptDecision::Forward {
                raw: entry.original_raw,
                modified: false,
            });
            let _ = self.events.send(NodeEvent::InterceptResolved {
                id,
                action: "auto_forward".into(),
            });
        }
    }

    pub fn should_intercept(&self, kind: InterceptKind, in_scope: bool) -> bool {
        if !self.is_enabled() {
            return false;
        }
        if self.scope_only() && !in_scope {
            return false;
        }
        match kind {
            InterceptKind::HttpRequest => true,
            InterceptKind::HttpResponse => self.intercept_responses(),
            InterceptKind::WsFrame => true,
        }
    }

    pub fn list_pending(&self, project_id: &str) -> Vec<PendingInterceptView> {
        let guard = self.pending.lock().unwrap();
        let mut items: Vec<PendingInterceptView> = guard
            .values()
            .filter(|e| e.view.project_id == project_id)
            .map(|e| e.view.clone())
            .collect();
        items.sort_by_key(|v| v.created_at_ms);
        items
    }

    /// Hold an in-flight payload until an operator or agent resolves it (forward or drop).
    pub async fn hold(
        &self,
        project_id: &str,
        kind: InterceptKind,
        scheme: &str,
        host: &str,
        port: u16,
        method: &str,
        path: &str,
        raw: Vec<u8>,
        attribution: &ActorAttribution,
    ) -> InterceptDecision {
        let id = new_id();
        let view = PendingInterceptView {
            id: id.clone(),
            project_id: project_id.to_string(),
            kind,
            host: host.to_string(),
            port,
            scheme: scheme.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            raw_text: String::from_utf8_lossy(&raw).to_string(),
            raw_base64: STANDARD.encode(&raw),
            actor_name: attribution.actor_name.clone(),
            task_id: attribution.task_id.clone(),
            created_at_ms: now_ms(),
        };

        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.pending.lock().unwrap();
            if !self.is_enabled() {
                return InterceptDecision::Forward {
                    raw,
                    modified: false,
                };
            }
            if guard.len() >= self.max_queue_len.load(Ordering::SeqCst) {
                let drop_on_overflow = self.overflow_drop.load(Ordering::SeqCst);
                let _ = self.events.send(NodeEvent::InterceptResolved {
                    id: id.clone(),
                    action: if drop_on_overflow {
                        "queue_overflow_drop".into()
                    } else {
                        "queue_overflow_forward".into()
                    },
                });
                return if drop_on_overflow {
                    InterceptDecision::Drop
                } else {
                    InterceptDecision::Forward {
                        raw,
                        modified: false,
                    }
                };
            }
            guard.insert(
                id.clone(),
                PendingEntry {
                    view: view.clone(),
                    original_raw: raw.clone(),
                    responder: tx,
                },
            );
        }
        let _ = self.events.send(NodeEvent::InterceptQueued(view));

        let timeout_secs = self.timeout_secs.load(Ordering::SeqCst);
        let awaited = if timeout_secs > 0 {
            match tokio::time::timeout(Duration::from_secs(timeout_secs), rx).await {
                Ok(res) => Some(res),
                Err(_) => {
                    // Timeout elapsed: remove from pending queue and apply configured overflow policy
                    let _ = self.pending.lock().unwrap().remove(&id);
                    let drop_on_timeout = self.overflow_drop.load(Ordering::SeqCst);
                    let _ = self.events.send(NodeEvent::InterceptResolved {
                        id: id.clone(),
                        action: if drop_on_timeout {
                            "timeout_drop".into()
                        } else {
                            "timeout_forward".into()
                        },
                    });
                    return if drop_on_timeout {
                        InterceptDecision::Drop
                    } else {
                        InterceptDecision::Forward {
                            raw,
                            modified: false,
                        }
                    };
                }
            }
        } else {
            Some(rx.await)
        };

        match awaited {
            Some(Ok(decision)) => decision,
            _ => InterceptDecision::Forward {
                raw,
                modified: false,
            },
        }
    }

    pub fn forward(
        &self,
        id: &str,
        edited_raw: Option<Vec<u8>>,
        auto_content_length: bool,
    ) -> Result<(), String> {
        let entry = {
            let mut guard = self.pending.lock().unwrap();
            guard
                .remove(id)
                .ok_or_else(|| format!("intercept item {id} not found"))?
        };

        let (final_raw, modified) = match edited_raw {
            Some(mut bytes) => {
                if auto_content_length && entry.view.kind != InterceptKind::WsFrame {
                    bytes = recalculate_content_length(&bytes);
                }
                let changed = bytes != entry.original_raw;
                (bytes, changed)
            }
            None => (entry.original_raw, false),
        };

        let _ = entry.responder.send(InterceptDecision::Forward {
            raw: final_raw,
            modified,
        });
        let _ = self.events.send(NodeEvent::InterceptResolved {
            id: id.to_string(),
            action: "forward".into(),
        });
        Ok(())
    }

    pub fn drop_item(&self, id: &str) -> Result<(), String> {
        let entry = {
            let mut guard = self.pending.lock().unwrap();
            guard
                .remove(id)
                .ok_or_else(|| format!("intercept item {id} not found"))?
        };
        let _ = entry.responder.send(InterceptDecision::Drop);
        let _ = self.events.send(NodeEvent::InterceptResolved {
            id: id.to_string(),
            action: "drop".into(),
        });
        Ok(())
    }
}
