use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    Human,
    Agent,
    Browser,
    Engine,
    /// A client outside Spidertron that presented no usable credential. Nobody can say who it
    /// is, whatever it calls itself.
    External,
}

impl ActorKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ActorKind::Human => "human",
            ActorKind::Agent => "agent",
            ActorKind::Browser => "browser",
            ActorKind::Engine => "engine",
            ActorKind::External => "external",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "human" => ActorKind::Human,
            "agent" => ActorKind::Agent,
            "browser" => ActorKind::Browser,
            "engine" => ActorKind::Engine,
            "external" => ActorKind::External,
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
    /// A Spidertron-owned interactive browser session driven through the Control API.
    Browser,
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
            TrafficSource::Browser => "browser",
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
            "browser" => TrafficSource::Browser,
            _ => TrafficSource::Proxy,
        }
    }
}

/// The actor name recorded for proxy traffic whose sender presented no usable credential.
pub const UNATTRIBUTED_ACTOR: &str = "unattributed";

/// Prefix of the scoped credentials a node issues (`spdr_...`). A proxy password with this
/// prefix is treated as a credential to verify, never as a task ID.
pub const SCOPED_TOKEN_PREFIX: &str = "spdr_";

/// How the actor named on a request was established. `source` says how traffic entered
/// Spidertron; the basis says why the actor name can, or cannot, be believed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AttributionBasis {
    /// Recorded before the basis was kept, or the code path does not state one.
    #[default]
    Unknown,
    /// No credential was presented. For proxy traffic the actor is the `unattributed`
    /// placeholder; for an API call on a node without authentication the name is the
    /// caller's unverified claim.
    Unauthenticated,
    /// A proxy client named itself with `Proxy-Authorization: Basic actor:task`. No
    /// credential was checked, so anyone reaching the proxy port can make this claim.
    ProxyClaim,
    /// A Control API caller with a valid operator (non-agent) credential named the actor:
    /// `X-Spidertron-Actor`, a CLI `--actor` flag, a body field, or the default `operator`.
    /// The credential is verified; the name is the holder's claim.
    OperatorClaim,
    /// The actor is the identity bound to the paired-agent API token that authenticated the
    /// call. Headers naming someone else are ignored.
    AgentToken,
    /// The actor is the identity bound to a paired-agent token presented as the proxy
    /// password (`Proxy-Authorization: Basic task:spdr_...`).
    ProxyCredential,
    /// A credential-shaped proxy password (`spdr_...`) failed verification (unknown, revoked,
    /// expired, not a paired agent, or not granted the active project). The traffic is
    /// recorded as unattributed.
    RejectedCredential,
}

impl AttributionBasis {
    pub const ALL: [AttributionBasis; 7] = [
        AttributionBasis::Unknown,
        AttributionBasis::Unauthenticated,
        AttributionBasis::ProxyClaim,
        AttributionBasis::OperatorClaim,
        AttributionBasis::AgentToken,
        AttributionBasis::ProxyCredential,
        AttributionBasis::RejectedCredential,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            AttributionBasis::Unknown => "unknown",
            AttributionBasis::Unauthenticated => "unauthenticated",
            AttributionBasis::ProxyClaim => "proxy_claim",
            AttributionBasis::OperatorClaim => "operator_claim",
            AttributionBasis::AgentToken => "agent_token",
            AttributionBasis::ProxyCredential => "proxy_credential",
            AttributionBasis::RejectedCredential => "rejected_credential",
        }
    }

    /// Unrecognised and empty values read as `Unknown`, so a row from an older or newer
    /// release never fails to load.
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "unauthenticated" => AttributionBasis::Unauthenticated,
            "proxy_claim" => AttributionBasis::ProxyClaim,
            "operator_claim" => AttributionBasis::OperatorClaim,
            "agent_token" => AttributionBasis::AgentToken,
            "proxy_credential" => AttributionBasis::ProxyCredential,
            "rejected_credential" => AttributionBasis::RejectedCredential,
            _ => AttributionBasis::Unknown,
        }
    }

    /// Whether the actor identity is bound to a verified credential rather than claimed.
    pub fn is_verified_identity(&self) -> bool {
        matches!(self, AttributionBasis::AgentToken | AttributionBasis::ProxyCredential)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActorAttribution {
    pub actor_name: String,
    pub actor_kind: ActorKind,
    pub task_id: Option<String>,
    /// How `actor_name`/`actor_kind` were established. Defaults to `unknown` when absent.
    #[serde(default)]
    pub basis: AttributionBasis,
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
            basis: AttributionBasis::Unknown,
        }
    }

    pub fn with_basis(mut self, basis: AttributionBasis) -> Self {
        self.basis = basis;
        self
    }

    /// Proxy traffic whose sender presented no usable credential: never the operator, never
    /// an agent.
    pub fn unattributed(task_id: Option<String>, basis: AttributionBasis) -> Self {
        Self::new(UNATTRIBUTED_ACTOR, ActorKind::External, task_id).with_basis(basis)
    }

    /// Default attribution for proxy traffic without credentials.
    pub fn proxy_default(task_id: Option<String>) -> Self {
        Self::unattributed(task_id, AttributionBasis::Unauthenticated)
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
    /// How the actor was established; `unknown` for envelopes built before it was kept.
    #[serde(default)]
    pub attribution_basis: AttributionBasis,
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
            attribution_basis: attribution.basis,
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

    #[test]
    fn attribution_basis_round_trips_and_defaults_to_unknown() {
        for basis in AttributionBasis::ALL {
            assert_eq!(AttributionBasis::parse(basis.as_str()), basis);
            assert_eq!(serde_json::to_value(basis).unwrap(), basis.as_str());
        }
        assert_eq!(AttributionBasis::parse(""), AttributionBasis::Unknown);
        assert_eq!(AttributionBasis::parse("from-the-future"), AttributionBasis::Unknown);
        // A record serialized before the basis existed still reads.
        let legacy: ActorAttribution =
            serde_json::from_str(r#"{"actor_name":"proxy","actor_kind":"browser","task_id":null}"#).unwrap();
        assert_eq!(legacy.basis, AttributionBasis::Unknown);
        assert_eq!(legacy.actor_kind, ActorKind::Browser);
        let unattributed = ActorAttribution::proxy_default(None);
        assert_eq!(unattributed.actor_name, UNATTRIBUTED_ACTOR);
        assert_eq!(unattributed.actor_kind, ActorKind::External);
        assert_eq!(unattributed.basis, AttributionBasis::Unauthenticated);
        assert!(!unattributed.basis.is_verified_identity());
        assert!(AttributionBasis::ProxyCredential.is_verified_identity());
        assert!(!AttributionBasis::ProxyClaim.is_verified_identity());
    }
}
