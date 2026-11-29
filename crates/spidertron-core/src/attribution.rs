use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    Human,
    Agent,
    Browser,
    Engine,
}

impl ActorKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ActorKind::Human => "human",
            ActorKind::Agent => "agent",
            ActorKind::Browser => "browser",
            ActorKind::Engine => "engine",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "human" => ActorKind::Human,
            "agent" => ActorKind::Agent,
            "browser" => ActorKind::Browser,
            "engine" => ActorKind::Engine,
            _ => ActorKind::Human,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrafficSource {
    Proxy,
    Intercept,
    Replay,
    Automate,
    Scanner,
    Crawler,
    Cli,
    Api,
}

impl TrafficSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            TrafficSource::Proxy => "proxy",
            TrafficSource::Intercept => "intercept",
            TrafficSource::Replay => "replay",
            TrafficSource::Automate => "automate",
            TrafficSource::Scanner => "scanner",
            TrafficSource::Crawler => "crawler",
            TrafficSource::Cli => "cli",
            TrafficSource::Api => "api",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "proxy" => TrafficSource::Proxy,
            "intercept" => TrafficSource::Intercept,
            "replay" => TrafficSource::Replay,
            "automate" => TrafficSource::Automate,
            "scanner" => TrafficSource::Scanner,
            "crawler" => TrafficSource::Crawler,
            "cli" => TrafficSource::Cli,
            "api" => TrafficSource::Api,
            _ => TrafficSource::Proxy,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActorAttribution {
    pub actor_name: String,
    pub actor_kind: ActorKind,
    pub task_id: Option<String>,
}

impl ActorAttribution {
    pub fn new(actor_name: impl Into<String>, actor_kind: ActorKind, task_id: Option<String>) -> Self {
        let cleaned = actor_name.into().trim().to_string();
        Self {
            actor_name: if cleaned.is_empty() {
                "operator".to_string()
            } else {
                cleaned
            },
            actor_kind,
            task_id: task_id.and_then(|t| {
                let trimmed = t.trim().to_string();
                if trimmed.is_empty() { None } else { Some(trimmed) }
            }),
        }
    }

    pub fn proxy_default(task_id: Option<String>) -> Self {
        Self::new("proxy", ActorKind::Browser, task_id)
    }

    pub fn engine(name: impl Into<String>, task_id: Option<String>) -> Self {
        Self::new(name, ActorKind::Engine, task_id)
    }
}

impl Default for ActorAttribution {
    fn default() -> Self {
        Self::new("operator", ActorKind::Human, None)
    }
}

/// Content-addressed scan artifact envelope designed so Phase 2 libp2p / nweb / scantoken
/// sharing plugs directly into Phase 1 stored records without schema rewrites.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanArtifactEnvelope {
    pub schema_version: u32,
    pub content_hash: String,
    pub artifact_type: String,
    pub origin_node_id: String,
    pub project_id: String,
    pub actor_name: String,
    pub task_id: Option<String>,
    pub sanitized: bool,
    pub created_at_ms: i64,
    pub payload: serde_json::Value,
}

impl ScanArtifactEnvelope {
    pub fn build(
        artifact_type: impl Into<String>,
        origin_node_id: impl Into<String>,
        project_id: impl Into<String>,
        attribution: &ActorAttribution,
        sanitized: bool,
        created_at_ms: i64,
        payload: serde_json::Value,
    ) -> Self {
        let artifact_type = artifact_type.into();
        let origin_node_id = origin_node_id.into();
        let project_id = project_id.into();
        let canonical = serde_json::to_vec(&payload).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(artifact_type.as_bytes());
        hasher.update(b":");
        hasher.update(&canonical);
        let content_hash = format!("sha256:{}", hex::encode(hasher.finalize()));

        Self {
            schema_version: 1,
            content_hash,
            artifact_type,
            origin_node_id,
            project_id,
            actor_name: attribution.actor_name.clone(),
            task_id: attribution.task_id.clone(),
            sanitized,
            created_at_ms,
            payload,
        }
    }
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_envelope_hash_is_deterministic() {
        let attr = ActorAttribution::new("fabian", ActorKind::Agent, Some("task-1".into()));
        let a = ScanArtifactEnvelope::build(
            "http_exchange",
            "ed25519:node1",
            "proj-1",
            &attr,
            false,
            1700000000000,
            serde_json::json!({"method": "GET", "path": "/"}),
        );
        let b = ScanArtifactEnvelope::build(
            "http_exchange",
            "ed25519:node1",
            "proj-1",
            &attr,
            false,
            1700000000000,
            serde_json::json!({"method": "GET", "path": "/"}),
        );
        assert_eq!(a.content_hash, b.content_hash);
        assert!(a.content_hash.starts_with("sha256:"));
    }
}
