//! Agent pairing: an agent without a credential announces itself, the operator sees its name
//! and pairing code, and an approval mints a scoped token that only that agent can collect.
//!
//! This module holds the rules and the in-memory request book; the node owns persistence of
//! the policy, token creation and the HTTP surface.

use crate::auth::{hash_token_sha256, ApiTokenRole};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Requests waiting for a decision at one time. A flood cannot grow the operator's list.
pub const MAX_PENDING_REQUESTS: usize = 16;
/// Decided and expired requests kept for display.
pub const MAX_RESOLVED_REQUESTS: usize = 50;
/// How long a request waits for a decision.
pub const PENDING_LIFETIME_MS: i64 = 10 * 60 * 1000;
/// How long an approved token waits to be collected before it is revoked.
pub const COLLECT_LIFETIME_MS: i64 = 10 * 60 * 1000;
pub const MAX_AGENT_NAME_CHARS: usize = 64;
/// Characters of a pairing code: 26 symbols of 5 bits, 130 bits.
pub const PAIRING_CODE_SYMBOLS: usize = 26;
pub const MAX_REQUESTED_PROJECTS: usize = 16;
pub const MAX_TOKEN_LIFETIME_SECS: i64 = 90 * 24 * 60 * 60;

/// No I, L, O or U: the code is read by a person comparing two screens.
const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PairingMode {
    /// Every request waits for the operator.
    #[default]
    Ask,
    AutoApprove,
    AutoReject,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairingPolicy {
    #[serde(default)]
    pub mode: PairingMode,
    /// The most a paired agent can be granted; `admin` is never granted by pairing.
    #[serde(default = "default_role")]
    pub role: ApiTokenRole,
    /// Lifetime of a granted token; absent means it does not expire.
    #[serde(default)]
    pub token_lifetime_secs: Option<i64>,
    /// While the mode is `ask`, a request that names only these projects is approved without
    /// asking. Has no effect in the two automatic modes.
    #[serde(default)]
    pub auto_approve_project_ids: Vec<String>,
}

fn default_role() -> ApiTokenRole {
    ApiTokenRole::RequestGen
}

impl Default for PairingPolicy {
    fn default() -> Self {
        Self { mode: PairingMode::Ask, role: default_role(), token_lifetime_secs: None, auto_approve_project_ids: Vec::new() }
    }
}

impl PairingPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.role == ApiTokenRole::Admin {
            return Err("pairing never grants the admin role; create an admin token explicitly".into());
        }
        validate_lifetime(self.token_lifetime_secs)?;
        if self.auto_approve_project_ids.len() > 256 {
            return Err("at most 256 projects can be approved automatically".into());
        }
        Ok(())
    }

    /// What the policy decides for a request for `project_ids`, if anything.
    pub fn decision_for(&self, project_ids: &[String]) -> Option<bool> {
        match self.mode {
            PairingMode::AutoApprove => Some(true),
            PairingMode::AutoReject => Some(false),
            PairingMode::Ask => (!project_ids.is_empty()
                && project_ids.iter().all(|id| self.auto_approve_project_ids.contains(id)))
                .then_some(true),
        }
    }
}

/// A token lifetime is either absent (no expiry) or between a minute and ninety days.
pub fn validate_lifetime(secs: Option<i64>) -> Result<(), String> {
    match secs {
        Some(secs) if !(60..=MAX_TOKEN_LIFETIME_SECS).contains(&secs) => Err(format!(
            "token lifetime must be between 60 and {MAX_TOKEN_LIFETIME_SECS} seconds, or absent for no expiry"
        )),
        _ => Ok(()),
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PairingStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
}

/// What the operator sees. Carries no secret.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairingRequestView {
    pub id: String,
    pub agent_name: String,
    /// Shown to the agent and to the operator, who compares the two.
    pub pairing_code: String,
    pub requested_role: ApiTokenRole,
    /// Projects the agent asks to work in, already resolved to existing project ids.
    #[serde(default)]
    pub project_ids: Vec<String>,
    /// Set when a paired agent asks for more projects: the credential that would be widened.
    /// Absent for a new agent, which gets a new credential.
    #[serde(default)]
    pub existing_token_id: Option<String>,
    pub status: PairingStatus,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    /// Network peer that sent the request, when known.
    #[serde(default)]
    pub remote_addr: Option<String>,
    /// `operator` or `policy`.
    #[serde(default)]
    pub decided_by: Option<String>,
    #[serde(default)]
    pub decided_at_ms: Option<i64>,
    #[serde(default)]
    pub granted_role: Option<ApiTokenRole>,
    #[serde(default)]
    pub token_id: Option<String>,
    /// The agent has fetched its token.
    #[serde(default)]
    pub collected: bool,
}

struct Entry {
    view: PairingRequestView,
    secret_sha256: String,
    /// Held only until the agent collects it.
    token: Option<String>,
}

/// What the agent gets back from a new request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPairing {
    pub view: PairingRequestView,
    /// Returned once, to the requester only.
    pub secret: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingError {
    InvalidName(String),
    TooManyPending,
    NotFound,
    NotPending,
    BadSecret,
}

impl std::fmt::Display for PairingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PairingError::InvalidName(reason) => write!(f, "invalid agent name: {reason}"),
            PairingError::TooManyPending => write!(f, "too many pairing requests are waiting for the operator"),
            PairingError::NotFound => write!(f, "pairing request not found"),
            PairingError::NotPending => write!(f, "pairing request is no longer pending"),
            PairingError::BadSecret => write!(f, "pairing secret does not match"),
        }
    }
}

/// The agent's poll result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingPoll {
    pub view: PairingRequestView,
    /// Present exactly once, on the first poll after approval.
    pub token: Option<String>,
}

fn random_bytes() -> [u8; 32] {
    // Two version-4 UUIDs carry 244 random bits; the digest spreads them over 256.
    let mut hasher = Sha256::new();
    hasher.update(uuid::Uuid::new_v4().as_bytes());
    hasher.update(uuid::Uuid::new_v4().as_bytes());
    hasher.finalize().into()
}

/// A 130-bit code in five-character groups, for example `7K2QX-...-M`.
pub fn generate_pairing_code() -> String {
    encode_pairing_code(&random_bytes())
}

fn encode_pairing_code(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(PAIRING_CODE_SYMBOLS + PAIRING_CODE_SYMBOLS / 5);
    let (mut acc, mut bits, mut symbols) = (0u32, 0u32, 0usize);
    for byte in bytes {
        acc = (acc << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 && symbols < PAIRING_CODE_SYMBOLS {
            bits -= 5;
            if symbols > 0 && symbols % 5 == 0 {
                out.push('-');
            }
            out.push(CODE_ALPHABET[((acc >> bits) & 31) as usize] as char);
            symbols += 1;
        }
    }
    out
}

pub fn generate_pairing_secret() -> String {
    format!("spdp_{}", hex::encode(random_bytes()))
}

/// Names are shown to the operator next to an approve button, so they stay plain.
pub fn validate_agent_name(raw: &str) -> Result<String, PairingError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(PairingError::InvalidName("name must not be empty".into()));
    }
    if name.chars().count() > MAX_AGENT_NAME_CHARS {
        return Err(PairingError::InvalidName(format!("at most {MAX_AGENT_NAME_CHARS} characters")));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '@' | '/' | ':')) {
        return Err(PairingError::InvalidName("use ASCII letters, digits, space and - _ . @ / :".into()));
    }
    Ok(name.to_string())
}

/// The role a request may ask for; anything above `request_gen` is refused up front.
pub fn parse_requested_role(raw: Option<&str>) -> Result<ApiTokenRole, String> {
    let role = match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(text) => ApiTokenRole::parse(text)?,
        None => ApiTokenRole::RequestGen,
    };
    if role == ApiTokenRole::Admin {
        return Err("pairing cannot request the admin role".into());
    }
    Ok(role)
}

/// The lesser of what was asked for and what the policy or operator allows.
pub fn grant_role(requested: ApiTokenRole, ceiling: ApiTokenRole) -> ApiTokenRole {
    if requested == ApiTokenRole::ReadOnly || ceiling == ApiTokenRole::ReadOnly {
        ApiTokenRole::ReadOnly
    } else {
        ApiTokenRole::RequestGen
    }
}

/// In-memory pairing requests. Nothing here survives a restart: a pending request is void
/// when the node goes away, and granted tokens live in the token store.
#[derive(Default)]
pub struct PairingBook {
    entries: Vec<Entry>,
}

impl PairingBook {
    /// Marks overdue pending requests expired. Returns the changed views and the ids of
    /// approved tokens that were never collected and must be revoked.
    pub fn sweep(&mut self, now_ms: i64) -> (Vec<PairingRequestView>, Vec<String>) {
        let mut changed = Vec::new();
        let mut uncollected = Vec::new();
        for entry in &mut self.entries {
            if entry.view.status == PairingStatus::Pending && now_ms >= entry.view.expires_at_ms {
                entry.view.status = PairingStatus::Expired;
                entry.view.decided_at_ms = Some(now_ms);
                changed.push(entry.view.clone());
            } else if entry.view.status == PairingStatus::Approved && entry.token.is_some()
                && now_ms >= entry.view.decided_at_ms.unwrap_or(0) + COLLECT_LIFETIME_MS
            {
                entry.token = None;
                entry.view.status = PairingStatus::Expired;
                if let Some(token_id) = entry.view.token_id.clone() {
                    uncollected.push(token_id);
                }
                changed.push(entry.view.clone());
            }
        }
        // Oldest resolved requests fall off the display list.
        let resolved = self.entries.iter().filter(|e| e.view.status != PairingStatus::Pending).count();
        let mut drop = resolved.saturating_sub(MAX_RESOLVED_REQUESTS);
        self.entries.retain(|entry| {
            if drop > 0 && entry.view.status != PairingStatus::Pending && entry.token.is_none() {
                drop -= 1;
                false
            } else {
                true
            }
        });
        (changed, uncollected)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn request(
        &mut self, id: String, agent_name: &str, requested_role: ApiTokenRole,
        project_ids: Vec<String>, existing_token_id: Option<String>,
        remote_addr: Option<String>, now_ms: i64,
    ) -> Result<NewPairing, PairingError> {
        let agent_name = validate_agent_name(agent_name)?;
        let pending = self.entries.iter().filter(|e| e.view.status == PairingStatus::Pending).count();
        if pending >= MAX_PENDING_REQUESTS {
            return Err(PairingError::TooManyPending);
        }
        let secret = generate_pairing_secret();
        let view = PairingRequestView {
            id, agent_name, pairing_code: generate_pairing_code(), requested_role,
            project_ids, existing_token_id,
            status: PairingStatus::Pending, created_at_ms: now_ms,
            expires_at_ms: now_ms + PENDING_LIFETIME_MS, remote_addr,
            decided_by: None, decided_at_ms: None, granted_role: None, token_id: None, collected: false,
        };
        self.entries.push(Entry { view: view.clone(), secret_sha256: hash_token_sha256(&secret), token: None });
        Ok(NewPairing { view, secret })
    }

    pub fn list(&self) -> Vec<PairingRequestView> {
        let mut views: Vec<PairingRequestView> = self.entries.iter().map(|e| e.view.clone()).collect();
        views.sort_by_key(|view| std::cmp::Reverse(view.created_at_ms));
        views
    }

    pub fn get(&self, id: &str) -> Option<PairingRequestView> {
        self.entries.iter().find(|e| e.view.id == id).map(|e| e.view.clone())
    }

    fn pending_mut(&mut self, id: &str) -> Result<&mut Entry, PairingError> {
        let entry = self.entries.iter_mut().find(|e| e.view.id == id).ok_or(PairingError::NotFound)?;
        if entry.view.status != PairingStatus::Pending {
            return Err(PairingError::NotPending);
        }
        Ok(entry)
    }

    /// Records an approval. `token` is the new credential's plaintext, or `None` when an
    /// existing credential was widened and there is nothing to collect.
    #[allow(clippy::too_many_arguments)]
    pub fn approve(
        &mut self, id: &str, decided_by: &str, granted_role: ApiTokenRole,
        project_ids: Vec<String>, token_id: String, token: Option<String>, now_ms: i64,
    ) -> Result<PairingRequestView, PairingError> {
        let entry = self.pending_mut(id)?;
        entry.view.project_ids = project_ids;
        entry.view.collected = token.is_none();
        entry.view.status = PairingStatus::Approved;
        entry.view.decided_by = Some(decided_by.to_string());
        entry.view.decided_at_ms = Some(now_ms);
        entry.view.granted_role = Some(granted_role);
        entry.view.token_id = Some(token_id);
        entry.token = token;
        Ok(entry.view.clone())
    }

    pub fn reject(&mut self, id: &str, decided_by: &str, now_ms: i64) -> Result<PairingRequestView, PairingError> {
        let entry = self.pending_mut(id)?;
        entry.view.status = PairingStatus::Rejected;
        entry.view.decided_by = Some(decided_by.to_string());
        entry.view.decided_at_ms = Some(now_ms);
        Ok(entry.view.clone())
    }

    /// The agent's view of its own request. The token is handed over once.
    pub fn poll(&mut self, id: &str, secret: &str) -> Result<PairingPoll, PairingError> {
        let entry = self.entries.iter_mut().find(|e| e.view.id == id).ok_or(PairingError::NotFound)?;
        if entry.secret_sha256 != hash_token_sha256(secret) {
            return Err(PairingError::BadSecret);
        }
        let token = entry.token.take();
        if token.is_some() {
            entry.view.collected = true;
        }
        Ok(PairingPoll { view: entry.view.clone(), token })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_codes_carry_130_bits_in_an_unambiguous_alphabet() {
        let code = generate_pairing_code();
        let symbols: String = code.chars().filter(|c| *c != '-').collect();
        assert_eq!((symbols.len(), code.len()), (26, 31), "{code}");
        assert!(symbols.bytes().all(|b| CODE_ALPHABET.contains(&b)), "{code}");
        assert!(code.split('-').take(5).all(|group| group.len() == 5) && code.split('-').count() == 6, "{code}");
        assert!(!symbols.contains(['I', 'L', 'O', 'U']));
        // Every input bit of the first 130 reaches the output.
        assert_eq!(encode_pairing_code(&[0u8; 32]), "00000-00000-00000-00000-00000-0");
        assert_eq!(encode_pairing_code(&[0xFFu8; 32]), "ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-Z");
        let mut one = [0u8; 32];
        one[16] = 0b0100_0000; // bit 130 of the input
        assert_eq!(encode_pairing_code(&one), "00000-00000-00000-00000-00000-1");
        one[16] = 0b0010_0000; // bit 131 is not used
        assert_eq!(encode_pairing_code(&one), "00000-00000-00000-00000-00000-0");
        let many: std::collections::HashSet<String> = (0..200).map(|_| generate_pairing_code()).collect();
        assert_eq!(many.len(), 200);
        let secret = generate_pairing_secret();
        assert!(secret.starts_with("spdp_") && secret.len() == 69 && secret != generate_pairing_secret());
    }

    #[test]
    fn names_roles_and_policy_are_bounded() {
        assert_eq!(validate_agent_name("  recon-bot 2 ").unwrap(), "recon-bot 2");
        for bad in ["", "   ", "<b>x</b>", "a\nb", "naïve", &"x".repeat(65)] {
            assert!(matches!(validate_agent_name(bad), Err(PairingError::InvalidName(_))), "{bad:?}");
        }
        assert_eq!(parse_requested_role(None).unwrap(), ApiTokenRole::RequestGen);
        assert_eq!(parse_requested_role(Some("read_only")).unwrap(), ApiTokenRole::ReadOnly);
        assert!(parse_requested_role(Some("admin")).is_err() && parse_requested_role(Some("root")).is_err());
        assert_eq!(grant_role(ApiTokenRole::RequestGen, ApiTokenRole::ReadOnly), ApiTokenRole::ReadOnly);
        assert_eq!(grant_role(ApiTokenRole::ReadOnly, ApiTokenRole::RequestGen), ApiTokenRole::ReadOnly);
        assert_eq!(grant_role(ApiTokenRole::RequestGen, ApiTokenRole::RequestGen), ApiTokenRole::RequestGen);
        let mut policy = PairingPolicy::default();
        // A granted token does not expire unless the operator sets a lifetime.
        assert_eq!((policy.mode, policy.role, policy.token_lifetime_secs), (PairingMode::Ask, ApiTokenRole::RequestGen, None));
        assert!(policy.validate().is_ok());
        policy.role = ApiTokenRole::Admin;
        assert!(policy.validate().is_err());
        policy = PairingPolicy { token_lifetime_secs: Some(59), ..PairingPolicy::default() };
        assert!(policy.validate().is_err());
        policy.token_lifetime_secs = Some(3_600);
        assert!(policy.validate().is_ok() && validate_lifetime(None).is_ok() && validate_lifetime(Some(MAX_TOKEN_LIFETIME_SECS + 1)).is_err());
        // Listed projects are approved without asking; anything else waits for the operator.
        let (a, b, c) = ("a".to_string(), "b".to_string(), "c".to_string());
        let listed = PairingPolicy { auto_approve_project_ids: vec![a.clone(), b.clone()], ..PairingPolicy::default() };
        assert_eq!(listed.decision_for(&[a.clone()]), Some(true));
        assert_eq!(listed.decision_for(&[a.clone(), b.clone()]), Some(true));
        assert_eq!(listed.decision_for(&[a.clone(), c.clone()]), None);
        assert_eq!(listed.decision_for(&[]), None);
        assert_eq!(PairingPolicy::default().decision_for(&[a.clone()]), None);
        assert_eq!(PairingPolicy { mode: PairingMode::AutoReject, ..listed.clone() }.decision_for(&[a.clone()]), Some(false));
        assert_eq!(PairingPolicy { mode: PairingMode::AutoApprove, ..PairingPolicy::default() }.decision_for(&[c]), Some(true));
        // An older saved policy without the newer fields still loads.
        let loaded: PairingPolicy = serde_json::from_str(r#"{"mode":"auto_reject"}"#).unwrap();
        assert_eq!((loaded.mode, loaded.role, loaded.token_lifetime_secs), (PairingMode::AutoReject, ApiTokenRole::RequestGen, None));
        assert!(loaded.auto_approve_project_ids.is_empty());
    }

    #[test]
    fn a_request_is_decided_once_and_its_token_is_collected_once_with_the_secret() {
        let mut book = PairingBook::default();
        let new = book.request("r1".into(), "recon-bot", ApiTokenRole::RequestGen, vec!["p1".into()], None, Some("127.0.0.1".into()), 1_000).unwrap();
        assert_eq!((new.view.status, new.view.expires_at_ms), (PairingStatus::Pending, 1_000 + PENDING_LIFETIME_MS));
        assert!(!format!("{:?}", new.view).contains(&new.secret));

        assert_eq!(book.poll("r1", "wrong"), Err(PairingError::BadSecret));
        assert_eq!(book.poll("nope", &new.secret), Err(PairingError::NotFound));
        let waiting = book.poll("r1", &new.secret).unwrap();
        assert_eq!((waiting.view.status, waiting.token), (PairingStatus::Pending, None));

        let approved = book.approve("r1", "operator", ApiTokenRole::RequestGen, vec!["p1".into()], "t1".into(), Some("spdr_secret".into()), 2_000).unwrap();
        assert_eq!((approved.status, approved.token_id.as_deref(), approved.collected), (PairingStatus::Approved, Some("t1"), false));
        assert_eq!(book.approve("r1", "operator", ApiTokenRole::RequestGen, vec![], "t2".into(), Some("x".into()), 2_001), Err(PairingError::NotPending));
        assert_eq!(book.reject("r1", "operator", 2_001), Err(PairingError::NotPending));
        // The list never carries the token or the secret.
        let listed = serde_json::to_string(&book.list()).unwrap();
        assert!(!listed.contains("spdr_secret") && !listed.contains(&new.secret), "{listed}");

        assert_eq!(book.poll("r1", "wrong"), Err(PairingError::BadSecret));
        let first = book.poll("r1", &new.secret).unwrap();
        assert_eq!((first.token.as_deref(), first.view.collected), (Some("spdr_secret"), true));
        let second = book.poll("r1", &new.secret).unwrap();
        assert_eq!((second.token, second.view.collected, second.view.status), (None, true, PairingStatus::Approved));

        let other = book.request("r2".into(), "other", ApiTokenRole::ReadOnly, vec![], None, None, 3_000).unwrap();
        assert_eq!(book.reject("r2", "policy", 3_001).unwrap().status, PairingStatus::Rejected);
        assert_eq!(book.poll("r2", &other.secret).unwrap().token, None);
        assert_eq!(book.list().iter().map(|v| v.id.as_str()).collect::<Vec<_>>(), ["r2", "r1"]);

        // Widening an existing credential leaves nothing to collect.
        book.request("r3".into(), "recon-bot", ApiTokenRole::RequestGen, vec!["p2".into()], Some("t1".into()), None, 4_000).unwrap();
        let widened = book.approve("r3", "operator", ApiTokenRole::RequestGen, vec!["p2".into()], "t1".into(), None, 4_001).unwrap();
        assert_eq!((widened.collected, widened.existing_token_id.as_deref(), widened.project_ids.clone()), (true, Some("t1"), vec!["p2".to_string()]));
        assert!(book.sweep(4_001 + COLLECT_LIFETIME_MS).1.is_empty(), "a widened credential is never revoked by the sweep");
    }

    #[test]
    fn pending_requests_are_capped_and_expire_and_uncollected_tokens_are_handed_back() {
        let mut book = PairingBook::default();
        for n in 0..MAX_PENDING_REQUESTS {
            book.request(format!("p{n}"), "bot", ApiTokenRole::RequestGen, vec![], None, None, 0).unwrap();
        }
        assert_eq!(book.request("extra".into(), "bot", ApiTokenRole::RequestGen, vec![], None, None, 0).unwrap_err(), PairingError::TooManyPending);
        book.approve("p0", "operator", ApiTokenRole::RequestGen, vec![], "tok-0".into(), Some("plain".into()), 10).unwrap();
        // A decision frees a slot.
        book.request("extra".into(), "bot", ApiTokenRole::RequestGen, vec![], None, None, 20).unwrap();

        let (changed, revoke) = book.sweep(PENDING_LIFETIME_MS - 1);
        assert!(changed.is_empty() && revoke.is_empty());
        let (changed, revoke) = book.sweep(PENDING_LIFETIME_MS);
        assert_eq!(changed.len(), MAX_PENDING_REQUESTS - 1);
        assert!(changed.iter().all(|view| view.status == PairingStatus::Expired) && revoke.is_empty());
        assert_eq!(book.approve("p1", "operator", ApiTokenRole::RequestGen, vec![], "t".into(), Some("x".into()), PENDING_LIFETIME_MS), Err(PairingError::NotPending));
        // The approved but never collected token is revoked after its window.
        let (changed, revoke) = book.sweep(10 + COLLECT_LIFETIME_MS);
        assert_eq!(revoke, vec!["tok-0".to_string()]);
        assert!(changed.iter().any(|view| view.id == "p0" && view.status == PairingStatus::Expired));
        // "extra" was created later and is still inside its own window.
        assert_eq!(book.get("extra").unwrap().status, PairingStatus::Pending);

        // Resolved history is bounded.
        let mut book = PairingBook::default();
        for n in 0..(MAX_RESOLVED_REQUESTS + 5) {
            book.request(format!("h{n}"), "bot", ApiTokenRole::RequestGen, vec![], None, None, n as i64).unwrap();
            book.reject(&format!("h{n}"), "operator", n as i64).unwrap();
        }
        book.sweep(1_000);
        let ids: Vec<String> = book.list().into_iter().map(|view| view.id).collect();
        assert_eq!(ids.len(), MAX_RESOLVED_REQUESTS);
        assert!(!ids.contains(&"h0".to_string()) && ids.contains(&format!("h{}", MAX_RESOLVED_REQUESTS + 4)));
    }
}
