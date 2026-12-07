//! Per-project confinement of agents to the project's Include scope.
//!
//! When the operator turns it on for a project, a request attributed to an agent that targets
//! anything outside that project's explicit Include rules is not sent. Requests by a person
//! are unaffected: Replay stays the place for deliberate out-of-scope research.

use spidertron_core::attribution::{ActorAttribution, ActorKind};
use spidertron_core::scope::is_in_scope;
use spidertron_store::ProjectStore;

const META_KEY: &str = "agent_scope_enforced_projects_v1";
/// `failure_stage` of an exchange that was refused before any network traffic.
pub const AGENT_SCOPE_STAGE: &str = "agent_scope";

/// Projects whose agents are confined to scope.
pub fn agent_scope_enforced_projects(store: &dyn ProjectStore) -> Vec<String> {
    store.get_meta(META_KEY).ok().flatten()
        .and_then(|json| serde_json::from_str::<Vec<String>>(&json).ok())
        .unwrap_or_default()
}

pub fn agent_scope_enforced(store: &dyn ProjectStore, project_id: &str) -> bool {
    agent_scope_enforced_projects(store).iter().any(|id| id == project_id)
}

pub fn set_agent_scope_enforced(store: &dyn ProjectStore, project_id: &str, enforced: bool) -> Result<(), String> {
    let mut projects = agent_scope_enforced_projects(store);
    projects.retain(|id| id != project_id);
    if enforced {
        projects.push(project_id.to_string());
    }
    let json = serde_json::to_string(&projects).map_err(|e| e.to_string())?;
    store.set_meta(META_KEY, &json).map_err(|e| e.to_string())
}

/// Why this agent may not send to the target, or `None` when it may.
pub fn agent_scope_violation(
    store: &dyn ProjectStore, project_id: &str, attribution: &ActorAttribution,
    scheme: &str, host: &str, port: u16, path: &str,
) -> Option<String> {
    if attribution.actor_kind != ActorKind::Agent || !agent_scope_enforced(store, project_id) {
        return None;
    }
    // A scope that cannot be read confines the agent to nothing.
    let rules = store.list_scope_rules(project_id).unwrap_or_default();
    if is_in_scope(&rules, scheme, host, port, path, false) {
        return None;
    }
    Some(format!(
        "agent scope enforcement: {scheme}://{host}:{port}{path} is outside this project's scope and agents are confined to it"
    ))
}

/// The path of a raw HTTP/1 request line, without its query; `/` when it cannot be read.
pub(crate) fn raw_request_path(raw: &[u8]) -> String {
    let line = raw.split(|byte| *byte == b'\n').next().unwrap_or_default();
    let target = String::from_utf8_lossy(line).split_whitespace().nth(1).unwrap_or("/").to_string();
    target.split('?').next().unwrap_or("/").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_line_path_is_read_without_the_query() {
        assert_eq!(raw_request_path(b"GET /a/b?x=1 HTTP/1.1\r\nHost: h\r\n\r\n"), "/a/b");
        assert_eq!(raw_request_path(b"POST /only HTTP/1.1\r\n\r\n"), "/only");
        assert_eq!(raw_request_path(b""), "/");
        assert_eq!(raw_request_path(b"garbage"), "/");
    }
}
