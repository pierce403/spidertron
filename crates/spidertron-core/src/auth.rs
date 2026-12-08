use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Current Control API contract version negotiated via `X-Spidertron-API-Version`.
pub const CONTROL_API_VERSION: &str = "1";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApiTokenRole {
    ReadOnly,
    RequestGen,
    Admin,
}

impl ApiTokenRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            ApiTokenRole::ReadOnly => "read_only",
            ApiTokenRole::RequestGen => "request_gen",
            ApiTokenRole::Admin => "admin",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read_only" | "readonly" | "read" => Ok(ApiTokenRole::ReadOnly),
            "request_gen" | "requestgen" | "operator" => Ok(ApiTokenRole::RequestGen),
            "admin" => Ok(ApiTokenRole::Admin),
            other => Err(format!(
                "unsupported token role '{other}'; expected one of: read_only, request_gen, admin"
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiTokenRecord {
    pub id: String,
    pub name: String,
    pub principal: String,
    pub role: ApiTokenRole,
    /// Empty means authorized across all projects; non-empty restricts access strictly to listed project IDs.
    #[serde(default)]
    pub project_ids: Vec<String>,
    pub token_prefix: String,
    pub token_sha256: String,
    #[serde(default)]
    pub revoked: bool,
    pub created_at_ms: i64,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub revoked_at_ms: Option<i64>,
}

/// Safe public view of a stored credential (omits the SHA-256 hash and never contains plaintext).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiTokenPublicView {
    pub id: String,
    pub name: String,
    pub principal: String,
    pub role: ApiTokenRole,
    pub project_ids: Vec<String>,
    pub token_prefix: String,
    pub revoked: bool,
    pub created_at_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub revoked_at_ms: Option<i64>,
}

impl From<&ApiTokenRecord> for ApiTokenPublicView {
    fn from(r: &ApiTokenRecord) -> Self {
        Self {
            id: r.id.clone(),
            name: r.name.clone(),
            principal: r.principal.clone(),
            role: r.role,
            project_ids: r.project_ids.clone(),
            token_prefix: r.token_prefix.clone(),
            revoked: r.revoked,
            created_at_ms: r.created_at_ms,
            expires_at_ms: r.expires_at_ms,
            revoked_at_ms: r.revoked_at_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthContext {
    pub principal: String,
    pub role: ApiTokenRole,
    /// Empty = unrestricted across all projects.
    pub allowed_projects: Vec<String>,
    pub token_id: Option<String>,
}

impl AuthContext {
    pub fn allows_project(&self, project_id: &str) -> bool {
        self.allowed_projects.is_empty() || self.allowed_projects.iter().any(|p| p == project_id)
    }
}

/// Hash a raw API token with SHA-256 hex for at-rest comparison without storing plaintext credentials.
pub fn hash_token_sha256(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Generate a high-entropy revocable scoped token (`spdr_<64 hex chars>`).
pub fn generate_scoped_token() -> String {
    let a = uuid::Uuid::new_v4().simple().to_string();
    let b = uuid::Uuid::new_v4().simple().to_string();
    format!("spdr_{a}{b}")
}

/// Validate optional `X-Spidertron-API-Version` header against supported Control API versions.
pub fn check_api_version(requested: Option<&str>) -> Result<(), String> {
    let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if raw == CONTROL_API_VERSION || raw == "1.0" {
        Ok(())
    } else {
        Err(format!(
            "unsupported X-Spidertron-API-Version '{raw}'; supported versions: [\"{CONTROL_API_VERSION}\"]"
        ))
    }
}

/// Extract the `{pid}` segment if `path` targets `/api/projects/{pid}` or `/api/projects/{pid}/...`.
pub fn extract_project_id_from_path(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/api/projects/")?;
    let seg = rest.split('/').next()?;
    if seg.is_empty() || seg == "active" {
        None
    } else {
        Some(seg)
    }
}

/// Enforce project scoping and role capability checks for every authenticated Control API call.
pub fn authorize_request(
    ctx: &AuthContext,
    method: &str,
    path: &str,
) -> Result<(), (u16, &'static str, String)> {
    let method_upper = method.to_ascii_uppercase();
    let is_read = matches!(method_upper.as_str(), "GET" | "HEAD" | "OPTIONS");

    // 1. Project isolation check
    if let Some(pid) = extract_project_id_from_path(path) {
        if !ctx.allows_project(pid) {
            return Err((
                403,
                "project_forbidden",
                format!(
                    "credential for principal '{}' is not authorized for project '{pid}'",
                    ctx.principal
                ),
            ));
        }
    }

    // 2. Global administrative surfaces always require unrestricted Admin credentials
    let is_global_admin_route = path.starts_with("/api/tokens")
        || path.starts_with("/api/pairing")
        || path == "/api/agents"
        || path.starts_with("/api/agents/")
        || path.starts_with("/api/listeners")
        || path.starts_with("/api/ca/import")
        || path.starts_with("/api/ca/rotate")
        || path.starts_with("/api/update/apply")
        || path.starts_with("/api/update/restart")
        || path.starts_with("/api/archive/import")
        || path.starts_with("/api/oast/start")
        || path.starts_with("/api/oast/stop")
        || path.starts_with("/api/projects/active")
        || (path == "/api/projects" && !is_read);

    if is_global_admin_route {
        if ctx.role != ApiTokenRole::Admin || !ctx.allowed_projects.is_empty() {
            return Err((
                403,
                "insufficient_role",
                format!(
                    "route '{method_upper} {path}' requires an unrestricted admin credential"
                ),
            ));
        }
        return Ok(());
    }

    // 3. Role capability checks
    match ctx.role {
        ApiTokenRole::Admin => Ok(()),
        ApiTokenRole::ReadOnly => {
            let is_stateless_query = path == "/api/query/validate"
                || path.ends_with("/query/eval")
                || path.ends_with("/reports/export")
                || path.ends_with("/archive/export")
                || path.starts_with("/api/rewrite-presets/preview")
                || path.starts_with("/api/tools/sequencer/analyze")
                || path.starts_with("/api/tools/jwt/")
                || path.starts_with("/api/tools/saml/")
                // Offline analysis of uploaded bytes or a captured exchange; writes nothing
                // but an audit row.
                || path.ends_with("/artifacts/inspect")
                || path.ends_with("/chain/read")
                // Byte-exact payload building: no network, no stored state.
                || path.starts_with("/api/tools/build/");
            if is_read || is_stateless_query {
                Ok(())
            } else {
                Err((
                    403,
                    "insufficient_role",
                    format!(
                        "read_only credential for '{}' cannot perform '{method_upper} {path}'",
                        ctx.principal
                    ),
                ))
            }
        }
        ApiTokenRole::RequestGen => {
            if is_read {
                return Ok(());
            }
            // Request-generating & analysis endpoints permitted for `request_gen` role
            let allowed_mutation = path.starts_with("/api/decoder/")
                || path.starts_with("/api/inspector/")
                || path.starts_with("/api/query/")
                || path.starts_with("/api/tools/")
                || path.contains("/tools/")
                || path == "/api/compare"
                || path.starts_with("/api/intercept/")
                || path.contains("/replay")
                || path.contains("/fuzz")
                || path.contains("/quickscan")
                || path.ends_with("/sitemap/audit")
                || path.contains("/discovery/")
                || path.contains("/specs/")
                || path.contains("/authz-matrices")
                || path.contains("/oast/")
                || path.contains("/workflows")
                || path.starts_with("/api/rewrite-presets/")
                || path.contains("/scan/")
                || path.contains("/intercept/")
                || path.contains("/queries")
                || path.ends_with("/query/eval")
                || path.ends_with("/ws-inject")
                || path.contains("/ws-conversations")
                || (path.contains("/exchanges/") && method_upper == "PATCH")
                || path.contains("/findings")
                || path.contains("/reports/")
                || path.ends_with("/archive/export")
                || path.contains("/import/har")
                || path.contains("/import/burp-xml")
                || path.contains("/tasks")
                || path.ends_with("/artifacts/inspect")
                // Interactive browser sessions send target traffic like Replay does.
                || path.contains("/browser/sessions")
                // Public-source research sends bounded credential-free requests.
                || path.ends_with("/research/runs")
                || path.ends_with("/chain/send");

            if allowed_mutation {
                Ok(())
            } else {
                Err((
                    403,
                    "insufficient_role",
                    format!(
                        "request_gen credential for '{}' cannot perform administrative mutation '{method_upper} {path}'",
                        ctx.principal
                    ),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_inspection_is_open_to_every_role_within_its_projects() {
        for role in [ApiTokenRole::ReadOnly, ApiTokenRole::RequestGen, ApiTokenRole::Admin] {
            let ctx = AuthContext { principal: "p".into(), role, allowed_projects: vec!["proj-a".into()], token_id: Some("t".into()) };
            assert!(authorize_request(&ctx, "POST", "/api/projects/proj-a/artifacts/inspect").is_ok(), "{role:?}");
            assert_eq!(authorize_request(&ctx, "POST", "/api/projects/proj-b/artifacts/inspect").unwrap_err().1, "project_forbidden");
        }
    }

    #[test]
    fn browser_sessions_are_driven_by_request_gen_and_read_by_everyone() {
        let ctx = |role| AuthContext { principal: "p".into(), role, allowed_projects: vec!["proj-a".into()], token_id: Some("t".into()) };
        for role in [ApiTokenRole::RequestGen, ApiTokenRole::Admin] {
            assert!(authorize_request(&ctx(role.clone()), "POST", "/api/projects/proj-a/browser/sessions").is_ok());
            assert!(authorize_request(&ctx(role.clone()), "POST", "/api/projects/proj-a/browser/sessions/s/click").is_ok());
            assert!(authorize_request(&ctx(role), "DELETE", "/api/projects/proj-a/browser/sessions/s").is_ok());
        }
        let read_only = ctx(ApiTokenRole::ReadOnly);
        assert!(authorize_request(&read_only, "GET", "/api/projects/proj-a/browser/sessions").is_ok());
        assert!(authorize_request(&read_only, "GET", "/api/projects/proj-a/browser/sessions/s/network").is_ok());
        assert_eq!(authorize_request(&read_only, "POST", "/api/projects/proj-a/browser/sessions").unwrap_err().1, "insufficient_role");
        assert_eq!(authorize_request(&read_only, "POST", "/api/projects/proj-a/browser/sessions/s/snapshot").unwrap_err().1, "insufficient_role");
        assert_eq!(authorize_request(&ctx(ApiTokenRole::RequestGen), "POST", "/api/projects/proj-b/browser/sessions").unwrap_err().1, "project_forbidden");
    }

    #[test]
    fn chain_reads_are_read_only_but_broadcast_requires_request_generation() {
        let ctx = |role| AuthContext { principal: "p".into(), role, allowed_projects: vec!["proj-a".into()], token_id: Some("t".into()) };
        assert!(authorize_request(&ctx(ApiTokenRole::ReadOnly), "POST", "/api/projects/proj-a/chain/read").is_ok());
        assert_eq!(authorize_request(&ctx(ApiTokenRole::ReadOnly), "POST", "/api/projects/proj-a/chain/send").unwrap_err().1, "insufficient_role");
        assert!(authorize_request(&ctx(ApiTokenRole::RequestGen), "POST", "/api/projects/proj-a/chain/send").is_ok());
        assert_eq!(authorize_request(&ctx(ApiTokenRole::RequestGen), "POST", "/api/projects/proj-b/chain/send").unwrap_err().1, "project_forbidden");
    }

    #[test]
    fn payload_builders_and_sse_reads_are_open_to_every_role() {
        for role in [ApiTokenRole::ReadOnly, ApiTokenRole::RequestGen, ApiTokenRole::Admin] {
            let ctx = AuthContext { principal: "p".into(), role, allowed_projects: vec!["proj-a".into()], token_id: Some("t".into()) };
            assert!(authorize_request(&ctx, "POST", "/api/tools/build/multipart").is_ok(), "{role:?}");
            assert!(authorize_request(&ctx, "POST", "/api/tools/build/archive").is_ok(), "{role:?}");
            assert!(authorize_request(&ctx, "GET", "/api/projects/proj-a/exchanges/e/sse").is_ok(), "{role:?}");
            assert_eq!(authorize_request(&ctx, "GET", "/api/projects/proj-b/exchanges/e/sse").unwrap_err().1, "project_forbidden");
        }
    }

    #[test]
    fn research_runs_are_read_by_auditors_and_started_by_request_generators() {
        let ctx = |role| AuthContext { principal: "p".into(), role, allowed_projects: vec!["proj-a".into()], token_id: Some("t".into()) };
        assert!(authorize_request(&ctx(ApiTokenRole::ReadOnly), "GET", "/api/projects/proj-a/research/runs").is_ok());
        assert_eq!(authorize_request(&ctx(ApiTokenRole::ReadOnly), "POST", "/api/projects/proj-a/research/runs").unwrap_err().1, "insufficient_role");
        assert!(authorize_request(&ctx(ApiTokenRole::RequestGen), "POST", "/api/projects/proj-a/research/runs").is_ok());
        assert_eq!(authorize_request(&ctx(ApiTokenRole::RequestGen), "POST", "/api/projects/proj-b/research/runs").unwrap_err().1, "project_forbidden");
    }

    #[test]
    fn role_and_project_authorization_matrix_enforces_least_privilege() {
        let ro = AuthContext {
            principal: "auditor".into(),
            role: ApiTokenRole::ReadOnly,
            allowed_projects: vec!["proj-a".into()],
            token_id: Some("t1".into()),
        };
        assert!(authorize_request(&ro, "GET", "/api/projects/proj-a/exchanges").is_ok());
        assert_eq!(
            authorize_request(&ro, "GET", "/api/projects/proj-b/exchanges")
                .unwrap_err()
                .1,
            "project_forbidden"
        );
        assert_eq!(
            authorize_request(&ro, "POST", "/api/projects/proj-a/replay/oneshot")
                .unwrap_err()
                .1,
            "insufficient_role"
        );

        let rg = AuthContext {
            principal: "scanner-bot".into(),
            role: ApiTokenRole::RequestGen,
            allowed_projects: vec!["proj-a".into()],
            token_id: Some("t2".into()),
        };
        assert!(authorize_request(&rg, "POST", "/api/projects/proj-a/replay/oneshot").is_ok());
        assert!(authorize_request(&rg, "POST", "/api/projects/proj-a/fuzz").is_ok());
        assert!(authorize_request(&rg, "POST", "/api/projects/proj-a/sitemap/audit").is_ok());
        assert!(authorize_request(&rg, "POST", "/api/compare").is_ok());
        assert_eq!(
            authorize_request(&rg, "PUT", "/api/projects/proj-a/routing")
                .unwrap_err()
                .1,
            "insufficient_role"
        );
        assert_eq!(
            authorize_request(&rg, "POST", "/api/tokens").unwrap_err().1,
            "insufficient_role"
        );
        // A paired agent can neither see nor decide other pairing requests.
        for (method, path) in [("GET", "/api/pairing"), ("PUT", "/api/pairing/policy"), ("POST", "/api/pairing/requests/r1/approve"),
            ("GET", "/api/agents"), ("GET", "/api/agents/other/activity"), ("PUT", "/api/agents/scope")] {
            assert_eq!(authorize_request(&rg, method, path).unwrap_err().1, "insufficient_role", "{method} {path}");
            assert_eq!(authorize_request(&ro, method, path).unwrap_err().1, "insufficient_role", "{method} {path}");
        }
        assert_eq!(
            authorize_request(&rg, "POST", "/api/projects/proj-b/fuzz")
                .unwrap_err()
                .1,
            "project_forbidden"
        );

        let proj_admin = AuthContext {
            principal: "proj-owner".into(),
            role: ApiTokenRole::Admin,
            allowed_projects: vec!["proj-a".into()],
            token_id: Some("t3".into()),
        };
        assert!(authorize_request(&proj_admin, "PUT", "/api/projects/proj-a/routing").is_ok());
        assert_eq!(
            authorize_request(&proj_admin, "POST", "/api/tokens")
                .unwrap_err()
                .1,
            "insufficient_role"
        );

        let root = AuthContext {
            principal: "root-admin".into(),
            role: ApiTokenRole::Admin,
            allowed_projects: Vec::new(),
            token_id: None,
        };
        assert!(authorize_request(&root, "POST", "/api/tokens").is_ok());
        assert!(authorize_request(&root, "POST", "/api/ca/rotate").is_ok());
    }

    #[test]
    fn token_hashing_and_api_version_negotiation_work() {
        let tok = generate_scoped_token();
        assert!(tok.starts_with("spdr_"));
        assert_eq!(tok.len(), 69);
        assert_eq!(hash_token_sha256(&tok).len(), 64);
        assert_ne!(hash_token_sha256(&tok), hash_token_sha256("other"));

        assert!(check_api_version(None).is_ok());
        assert!(check_api_version(Some("1")).is_ok());
        assert!(check_api_version(Some("1.0")).is_ok());
        assert!(check_api_version(Some("2")).is_err());
    }
}
