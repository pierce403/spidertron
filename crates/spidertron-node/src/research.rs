//! Bounded, opt-in public-source research (C1).
//!
//! This deliberately does not use Replay or the proxy capture store. Research requests carry no
//! project sessions, cookies, authorization headers, routing credentials, or target exchange IDs.

use crate::{api::attribution_from_headers, runtime::NodeRuntime};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spidertron_core::{
    attribution::{new_id, ActorKind, AttributionBasis},
    http::parse_raw_response,
    routing::RoutingConfig,
};
use spidertron_proxy::{connect_target, TargetEndpoint, WireReadLimits};
use std::{
    net::IpAddr,
    sync::{Arc, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::io::AsyncWriteExt;

const META_PREFIX: &str = "research_ledger:";
const MAX_SOURCES: usize = 20;
const MAX_SOURCE_BYTES: usize = 1_048_576;
const MAX_TOTAL_BYTES: usize = 4_194_304;
const MAX_TIMEOUT_MS: u64 = 30_000;
static LEDGER_APPEND_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

fn ledger_append_lock() -> &'static tokio::sync::Mutex<()> {
    LEDGER_APPEND_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResearchRequest {
    /// Must be true on every run; there is no ambient or project-wide opt-in.
    pub enabled: bool,
    pub allowed_domains: Vec<String>,
    pub sources: Vec<String>,
    #[serde(default = "default_source_bytes")]
    pub max_bytes_per_source: usize,
    #[serde(default = "default_total_bytes")]
    pub max_total_bytes: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Disabled by default. Intended for operator-approved intranet research and local fixtures.
    #[serde(default)]
    pub allow_private_networks: bool,
}

fn default_source_bytes() -> usize {
    262_144
}
fn default_total_bytes() -> usize {
    1_048_576
}
fn default_timeout_ms() -> u64 {
    10_000
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResearchCitation {
    pub url: String,
    pub domain: String,
    pub fetched_at_ms: u64,
    pub status: u16,
    pub media_type: Option<String>,
    pub bytes: usize,
    pub sha256: String,
    pub title: Option<String>,
    pub image_dimensions: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResearchRun {
    pub id: String,
    pub project_id: String,
    #[serde(default)]
    pub actor_name: String,
    #[serde(default = "default_research_actor_kind")]
    pub actor_kind: ActorKind,
    #[serde(default)]
    pub attribution_basis: AttributionBasis,
    #[serde(default)]
    pub task_id: Option<String>,
    pub separation: String,
    pub credential_policy: String,
    pub allowed_domains: Vec<String>,
    pub citations: Vec<ResearchCitation>,
    pub errors: Vec<String>,
    pub total_bytes: usize,
}

fn default_research_actor_kind() -> ActorKind {
    ActorKind::External
}

#[derive(Debug, Clone)]
struct SourceUrl {
    scheme: String,
    host: String,
    port: u16,
    target: String,
    canonical: String,
}

pub(crate) fn routes() -> Router<Arc<NodeRuntime>> {
    Router::new().route(
        "/api/projects/{pid}/research/runs",
        get(list_runs).post(run_research),
    )
}

fn error(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    (
        status,
        Json(serde_json::json!({"error": code, "message": message.into()})),
    )
}

fn normalize_domain(value: &str) -> Result<String, String> {
    let d = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty()
        || d.contains('/')
        || d.contains('@')
        || d.contains(':')
        || d.split('.').any(|p| p.is_empty())
    {
        return Err(format!("invalid allowed domain '{value}'"));
    }
    Ok(d)
}

fn parse_source_url(raw: &str) -> Result<SourceUrl, String> {
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
    {
        return Err("source URL must not contain control bytes, whitespace, or backslashes".into());
    }
    let (scheme, rest, default_port) = if let Some(v) = raw.strip_prefix("https://") {
        ("https", v, 443)
    } else if let Some(v) = raw.strip_prefix("http://") {
        ("http", v, 80)
    } else {
        return Err("source URL must use http:// or https://".into());
    };
    let split = rest.find(['/', '?']);
    let (authority, suffix) = match split {
        Some(at) if rest.as_bytes()[at] == b'?' => (&rest[..at], format!("/{}", &rest[at..])),
        Some(at) => (&rest[..at], rest[at..].to_string()),
        None => (rest, "/".into()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("source URL must not contain credentials".into());
    }
    if suffix.contains('#') {
        return Err("source URL fragments are not accepted".into());
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']').ok_or("invalid IPv6 authority")?;
        let host = &authority[1..end];
        let port = authority[end + 1..]
            .strip_prefix(':')
            .map(str::parse)
            .transpose()
            .map_err(|_| "invalid port")?
            .unwrap_or(default_port);
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse().map_err(|_| "invalid port")?)
    } else {
        (authority.to_string(), default_port)
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err("source URL host is empty".into());
    }
    Ok(SourceUrl {
        scheme: scheme.into(),
        host: host.clone(),
        port,
        target: suffix,
        canonical: raw.to_string(),
    })
}

fn is_private_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost") || !host.contains('.')
    {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => is_private_ip(ip),
        Err(_) => false,
    }
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
        }
        IpAddr::V6(ip) => {
            ip.to_ipv4().is_some_and(|v4| is_private_ip(IpAddr::V4(v4)))
                || ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
        }
    }
}

fn validate_request(req: &ResearchRequest) -> Result<(Vec<String>, Vec<SourceUrl>), String> {
    if !req.enabled {
        return Err("research requires enabled=true for this run".into());
    }
    if req.sources.is_empty() || req.sources.len() > MAX_SOURCES {
        return Err(format!("sources must contain 1..={MAX_SOURCES} URLs"));
    }
    if req.allowed_domains.is_empty() {
        return Err("allowed_domains must not be empty".into());
    }
    if req.max_bytes_per_source == 0 || req.max_bytes_per_source > MAX_SOURCE_BYTES {
        return Err(format!(
            "max_bytes_per_source must be 1..={MAX_SOURCE_BYTES}"
        ));
    }
    if req.max_total_bytes == 0 || req.max_total_bytes > MAX_TOTAL_BYTES {
        return Err(format!("max_total_bytes must be 1..={MAX_TOTAL_BYTES}"));
    }
    if req.timeout_ms < 100 || req.timeout_ms > MAX_TIMEOUT_MS {
        return Err(format!("timeout_ms must be 100..={MAX_TIMEOUT_MS}"));
    }
    let mut allowed = req
        .allowed_domains
        .iter()
        .map(|d| normalize_domain(d))
        .collect::<Result<Vec<_>, _>>()?;
    allowed.sort();
    allowed.dedup();
    let urls = req
        .sources
        .iter()
        .map(|s| parse_source_url(s))
        .collect::<Result<Vec<_>, _>>()?;
    for u in &urls {
        if !allowed.iter().any(|d| u.host == *d) {
            return Err(format!("domain '{}' is not exactly allowlisted", u.host));
        }
        if !req.allow_private_networks && is_private_host(&u.host) {
            return Err(format!(
                "private or local domain '{}' requires allow_private_networks=true",
                u.host
            ));
        }
    }
    Ok((allowed, urls))
}

async fn fetch_source(
    url: &SourceUrl,
    limit: usize,
    timeout_ms: u64,
    allow_private_networks: bool,
) -> Result<ResearchCitation, String> {
    let mut endpoint = TargetEndpoint::new(&url.host, url.port, url.scheme == "https");
    endpoint.alpn_protocols = vec![b"http/1.1".to_vec()];
    // Pin this connection to an address checked here. This avoids a second DNS answer changing a
    // public allowlisted name into a loopback/private destination between validation and connect.
    let resolved = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tokio::net::lookup_host((url.host.as_str(), url.port)),
    )
    .await
    .map_err(|_| "DNS lookup timed out".to_string())?
    .map_err(|e| format!("DNS lookup failed: {e}"))?
    .collect::<Vec<_>>();
    let chosen = resolved.first().ok_or("DNS lookup returned no addresses")?;
    if !allow_private_networks && resolved.iter().any(|addr| is_private_ip(addr.ip())) {
        return Err(
            "DNS resolved to a private or local address; allow_private_networks is false".into(),
        );
    }
    endpoint.connect_ip_override = Some(chosen.ip().to_string());
    let mut routing = RoutingConfig::default();
    routing.connect_timeout_ms = timeout_ms;
    routing.tls_trust.verify_upstream_certs = true;
    // Deliberately use a fresh default routing config: project proxy credentials, mTLS and DNS
    // overrides are not inherited by research.
    let mut connected = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        connect_target(&endpoint, &routing, None),
    )
    .await
    .map_err(|_| "connection timed out".to_string())?
    .map_err(|e| e.to_string())?;
    let authority =
        if (url.scheme == "https" && url.port == 443) || (url.scheme == "http" && url.port == 80) {
            url.host.clone()
        } else {
            format!("{}:{}", url.host, url.port)
        };
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Spidertron-Public-Research/1\r\nAccept: text/html,text/plain,application/json,image/*;q=0.8,*/*;q=0.1\r\nConnection: close\r\n\r\n", url.target, authority);
    connected
        .stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("write failed: {e}"))?;
    let detailed = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        spidertron_proxy::wire::read_raw_http_response_detailed(
            &mut connected.stream,
            &mut Vec::new(),
            "GET",
            WireReadLimits {
                max_header_bytes: 64 * 1024,
                max_body_bytes: limit,
                max_interim_responses: 2,
            },
        ),
    )
    .await
    .map_err(|_| "response timed out".to_string())?
    .map_err(|e| format!("read failed: {e}"))?;
    if !detailed.completeness.is_complete() {
        return Err(format!(
            "response exceeds or violates the configured byte budget: {}",
            detailed.completeness.describe()
        ));
    }
    let parsed =
        parse_raw_response(&detailed.raw).map_err(|e| format!("invalid HTTP response: {e}"))?;
    if (300..400).contains(&parsed.status_code) {
        return Err("redirect refused: each destination must be explicitly allowlisted and supplied as a source".into());
    }
    let body = &parsed.raw[parsed.body_offset..];
    let header = |name: &str| {
        parsed
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.trim().to_string())
    };
    let media_type = header("content-type").map(|v| {
        v.split(';')
            .next()
            .unwrap_or(&v)
            .trim()
            .to_ascii_lowercase()
    });
    let title = media_type
        .as_deref()
        .filter(|v| *v == "text/html")
        .and_then(|_| extract_html_title(body));
    let image_dimensions = media_type
        .as_deref()
        .filter(|v| v.starts_with("image/"))
        .and_then(|_| image_dimensions(body));
    Ok(ResearchCitation {
        url: url.canonical.clone(),
        domain: url.host.clone(),
        fetched_at_ms: now_ms(),
        status: parsed.status_code,
        media_type,
        bytes: body.len(),
        sha256: hex::encode(Sha256::digest(body)),
        title,
        image_dimensions,
    })
}

fn extract_html_title(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]);
    let lower = text.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open = lower[start..].find('>')? + start + 1;
    let end = lower[open..].find("</title>")? + open;
    let title = text[open..end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    (!title.is_empty()).then(|| title.chars().take(240).collect())
}

fn image_dimensions(body: &[u8]) -> Option<String> {
    if body.len() >= 24 && &body[..8] == b"\x89PNG\r\n\x1a\n" {
        return Some(format!(
            "{}x{}",
            u32::from_be_bytes(body[16..20].try_into().ok()?),
            u32::from_be_bytes(body[20..24].try_into().ok()?)
        ));
    }
    if body.len() >= 10 && (&body[..6] == b"GIF87a" || &body[..6] == b"GIF89a") {
        return Some(format!(
            "{}x{}",
            u16::from_le_bytes(body[6..8].try_into().ok()?),
            u16::from_le_bytes(body[8..10].try_into().ok()?)
        ));
    }
    None
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn ledger_key(pid: &str) -> String {
    format!("{META_PREFIX}{pid}")
}
fn load_runs(rt: &NodeRuntime, pid: &str) -> Vec<ResearchRun> {
    rt.store
        .get_meta(&ledger_key(pid))
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default()
}

async fn list_runs(
    Path(pid): Path<String>,
    State(rt): State<Arc<NodeRuntime>>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({"runs": load_runs(&rt, &pid)}))
}

async fn run_research(
    Path(pid): Path<String>,
    State(rt): State<Arc<NodeRuntime>>,
    headers: HeaderMap,
    Json(req): Json<ResearchRequest>,
) -> Result<Json<ResearchRun>, (StatusCode, Json<serde_json::Value>)> {
    let (allowed, urls) = validate_request(&req)
        .map_err(|e| error(StatusCode::BAD_REQUEST, "invalid_research_scope", e))?;
    let mut attribution = attribution_from_headers(&headers, &rt, None, None, None);
    if attribution
        .task_id
        .as_deref()
        .is_some_and(|task_id| rt.store.get_task(&pid, task_id).ok().flatten().is_none())
    {
        attribution.task_id = None;
    }
    let mut run = ResearchRun { id: format!("research-{}", new_id()), project_id: pid.clone(), actor_name: attribution.actor_name.clone(), actor_kind: attribution.actor_kind.clone(), attribution_basis: attribution.basis, task_id: attribution.task_id.clone(), separation: "research ledger; never target exchange history".into(), credential_policy: "fixed credential-free GET; no project sessions, cookies, authorization, mTLS, proxy credentials, or redirects".into(), allowed_domains: allowed, citations: Vec::new(), errors: Vec::new(), total_bytes: 0 };
    for url in urls {
        let remaining = req.max_total_bytes.saturating_sub(run.total_bytes);
        if remaining == 0 {
            run.errors.push("total byte budget exhausted".into());
            break;
        }
        match fetch_source(
            &url,
            req.max_bytes_per_source.min(remaining),
            req.timeout_ms,
            req.allow_private_networks,
        )
        .await
        {
            Ok(citation) => {
                run.total_bytes += citation.bytes;
                run.citations.push(citation);
            }
            Err(e) => run.errors.push(format!("{}: {e}", url.canonical)),
        }
    }
    // Fetches run concurrently, but this makes the ledger's read/append/write sequence atomic
    // within the node process so two completions cannot overwrite one another.
    let append_guard = ledger_append_lock().lock().await;
    let mut runs = load_runs(&rt, &pid);
    runs.push(run.clone());
    if runs.len() > 100 {
        runs.drain(..runs.len() - 100);
    }
    rt.store
        .set_meta(&ledger_key(&pid), &serde_json::to_string(&runs).unwrap())
        .map_err(|e| {
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "research_ledger_failed",
                e.to_string(),
            )
        })?;
    drop(append_guard);
    let status = if run.citations.is_empty() {
        "failed"
    } else if run.errors.is_empty() {
        "completed"
    } else {
        "partial"
    };
    rt.record_action(
        &pid,
        &attribution,
        "research.run",
        "research_run",
        &run.id,
        format!("Public-source research run {status}"),
        serde_json::json!({
            "status": status,
            "source_count": req.sources.len(),
            "citation_count": run.citations.len(),
            "error_count": run.errors.len(),
            "total_bytes": run.total_bytes,
        }),
    );
    Ok(Json(run))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn request(source: &str) -> ResearchRequest {
        ResearchRequest {
            enabled: true,
            allowed_domains: vec!["example.com".into()],
            sources: vec![source.into()],
            max_bytes_per_source: 1000,
            max_total_bytes: 1000,
            timeout_ms: 1000,
            allow_private_networks: false,
        }
    }

    #[test]
    fn scope_is_explicit_exact_and_credential_free() {
        assert!(validate_request(&request("https://example.com/advisory")).is_ok());
        assert!(validate_request(&request("https://example.com?notice=1")).is_ok());
        assert!(
            validate_request(&request("https://sub.example.com/advisory"))
                .unwrap_err()
                .contains("not exactly allowlisted")
        );
        assert!(validate_request(&request("https://user:pass@example.com/"))
            .unwrap_err()
            .contains("credentials"));
        assert!(validate_request(&request(
            "https://example.com/a\r\nAuthorization:%20Bearer%20secret"
        ))
        .unwrap_err()
        .contains("control bytes"));
        assert!(validate_request(&request("https://example.com/a\\b"))
            .unwrap_err()
            .contains("backslashes"));
        let mut disabled = request("https://example.com/");
        disabled.enabled = false;
        assert!(validate_request(&disabled)
            .unwrap_err()
            .contains("enabled=true"));
    }

    #[test]
    fn private_sources_and_budgets_are_guarded() {
        let mut local = request("http://127.0.0.1/");
        local.allowed_domains = vec!["127.0.0.1".into()];
        assert!(validate_request(&local)
            .unwrap_err()
            .contains("allow_private_networks=true"));
        local.allow_private_networks = true;
        assert!(validate_request(&local).is_ok());
        assert!(is_private_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_private_ip("::ffff:10.0.0.1".parse().unwrap()));
        local.max_total_bytes = MAX_TOTAL_BYTES + 1;
        assert!(validate_request(&local)
            .unwrap_err()
            .contains("max_total_bytes"));
    }

    #[test]
    fn metadata_extractors_do_not_capture_content() {
        assert_eq!(
            extract_html_title(b"<html><title> Public   Advisory </title><p>secret</p>"),
            Some("Public Advisory".into())
        );
        let mut png = vec![0; 24];
        png[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        png[16..20].copy_from_slice(&640u32.to_be_bytes());
        png[20..24].copy_from_slice(&480u32.to_be_bytes());
        assert_eq!(image_dimensions(&png), Some("640x480".into()));
    }

    #[tokio::test]
    async fn local_fetch_is_fixed_credential_free_and_cited() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let n = stream.read(&mut request).await.unwrap();
            request.truncate(n);
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 44\r\nConnection: close\r\n\r\n<html><title>Fixture Advisory</title></html>").await.unwrap();
            String::from_utf8(request).unwrap()
        });
        let raw = format!("http://127.0.0.1:{}/advisory", addr.port());
        let url = parse_source_url(&raw).unwrap();
        let citation = fetch_source(&url, 1024, 2_000, true).await.unwrap();
        let request = server.await.unwrap();
        assert!(request.starts_with("GET /advisory HTTP/1.1\r\n"));
        assert!(request.contains("User-Agent: Spidertron-Public-Research/1\r\n"));
        assert!(!request.to_ascii_lowercase().contains("authorization:"));
        assert!(!request.to_ascii_lowercase().contains("cookie:"));
        assert_eq!(citation.title.as_deref(), Some("Fixture Advisory"));
        assert_eq!(citation.bytes, 44);
        assert_eq!(citation.url, raw);
        assert_eq!(citation.sha256.len(), 64);
    }

    #[tokio::test]
    async fn injected_request_target_is_rejected_before_any_traffic() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut bad = request(&format!(
            "http://127.0.0.1:{}/ok\r\nCookie:%20stolen",
            addr.port()
        ));
        bad.allowed_domains = vec!["127.0.0.1".into()];
        bad.allow_private_networks = true;
        assert!(validate_request(&bad)
            .unwrap_err()
            .contains("control bytes"));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }
}
