//! An agent-oriented map of the application.
//!
//! History holds every request, which is far too much for a model to read. This module
//! folds it into one row per method and path shape: which statuses came back, which
//! parameters were seen, whether the server asked for credentials, and one exchange to open
//! for detail. Calls that scripts declare but nobody has sent yet are listed as not
//! observed, so the next request can be chosen without reading a bundle. Nothing here sends
//! traffic and nothing is specific to one application.

use serde::Serialize;
use spidertron_core::attribution::TrafficSource;
use spidertron_core::crawl::JsEndpointCall;
use spidertron_store::ExchangeSummary;
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceKind {
    /// Returns data or accepts a non-GET method.
    Api,
    /// An HTML page of its own.
    Page,
    /// Returns the same HTML document as many other paths: a client-side route or a
    /// catch-all, not a server endpoint.
    Fallback,
    /// A script, style sheet, image or font.
    Asset,
}

#[derive(Debug, Clone, Serialize)]
pub struct SurfaceEndpoint {
    pub method: String,
    pub path: String,
    pub kind: SurfaceKind,
    /// False when the call was only read from a script and never sent.
    pub observed: bool,
    pub statuses: Vec<u16>,
    pub content_type: String,
    pub query_parameters: Vec<String>,
    pub body_parameters: Vec<String>,
    /// A 401 or 403 was returned at least once.
    pub auth_required: bool,
    pub requests: usize,
    pub sample_exchange_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SurfacePage {
    pub total: usize,
    pub offset: usize,
    pub by_kind: BTreeMap<&'static str, usize>,
    pub exchanges_read: usize,
    /// True when the project has more history than was read.
    pub incomplete: bool,
    pub endpoints: Vec<SurfaceEndpoint>,
}

/// Replace path segments that look like record identifiers, so `/items/1` and `/items/2`
/// are one row.
pub fn path_shape(path: &str) -> String {
    let shaped: Vec<&str> = path.split('/').map(|segment| {
        let digits = !segment.is_empty() && segment.len() <= 20 && segment.bytes().all(|b| b.is_ascii_digit());
        let hexish = segment.len() >= 16 && segment.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
        if digits || hexish || segment == "{id}" { "{id}" } else { segment }
    }).collect();
    let joined = shaped.join("/");
    if joined.len() > 1 { joined.trim_end_matches('/').to_string() } else { joined }
}

fn is_asset(path: &str) -> bool {
    const EXTENSIONS: &[&str] = &[".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
        ".webp", ".avif", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".mp3", ".webm"];
    let lower = path.to_ascii_lowercase();
    EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
}

fn kind_name(kind: SurfaceKind) -> &'static str {
    match kind { SurfaceKind::Api => "api", SurfaceKind::Page => "page", SurfaceKind::Fallback => "fallback", SurfaceKind::Asset => "asset" }
}

struct Group {
    statuses: BTreeSet<u16>,
    content_type: String,
    query: BTreeSet<String>,
    requests: usize,
    sample: Option<(u8, String)>,
    html_lengths: Vec<i64>,
    all_html_ok: bool,
}

/// Build the map. `body_parameters` maps an exchange id to the parameter names of its
/// request body; `declared` are calls read from scripts.
pub fn agent_surface(
    exchanges: &[ExchangeSummary],
    total_exchanges: usize,
    body_parameters: &HashMap<String, Vec<String>>,
    declared: &[JsEndpointCall],
    kind: Option<SurfaceKind>,
    contains: Option<&str>,
    offset: usize,
    limit: usize,
) -> SurfacePage {
    // The HTML length shared by the most paths marks the catch-all document.
    let mut html_length_paths: HashMap<i64, BTreeSet<&str>> = HashMap::new();
    for exchange in exchanges {
        if exchange.method == "GET" && exchange.status_code == Some(200) && exchange.content_type.contains("html") && exchange.resp_len > 0 {
            html_length_paths.entry(exchange.resp_len).or_default().insert(exchange.path.as_str());
        }
    }
    let fallback_length = html_length_paths.iter()
        .filter(|(_, paths)| paths.len() >= 3)
        .max_by_key(|(length, paths)| (paths.len(), **length))
        .map(|(length, _)| *length);

    let mut groups: BTreeMap<(String, String), Group> = BTreeMap::new();
    for exchange in exchanges {
        let Some(status) = exchange.status_code else { continue; };
        let probe = matches!(exchange.source, TrafficSource::Scanner | TrafficSource::Automate);
        let key = (exchange.method.to_ascii_uppercase(), path_shape(&exchange.path));
        let group = groups.entry(key).or_insert_with(|| Group {
            statuses: BTreeSet::new(), content_type: String::new(), query: BTreeSet::new(), requests: 0,
            sample: None, html_lengths: Vec::new(), all_html_ok: true,
        });
        group.requests += 1;
        let html_ok = status == 200 && exchange.content_type.contains("html");
        if html_ok { group.html_lengths.push(exchange.resp_len); } else if !probe { group.all_html_ok = false; }
        // Probe traffic carries payloads: it counts as a request but does not describe the
        // endpoint's normal statuses or parameters.
        if probe { continue; }
        if group.statuses.len() < 6 { group.statuses.insert(status); }
        if group.content_type.is_empty() || (200..300).contains(&status) {
            group.content_type = exchange.content_type.split(';').next().unwrap_or("").trim().to_string();
        }
        for pair in exchange.query.split('&') {
            let name = pair.split('=').next().unwrap_or("");
            if !name.is_empty() && name.len() <= 64 && group.query.len() < 16 { group.query.insert(name.to_string()); }
        }
        // Prefer a successful exchange as the one to open.
        let rank = if (200..300).contains(&status) { 0 } else if (300..400).contains(&status) { 1 } else { 2 };
        if group.sample.as_ref().is_none_or(|(best, _)| rank < *best) {
            group.sample = Some((rank, exchange.id.clone()));
        }
    }

    let mut rows: Vec<SurfaceEndpoint> = Vec::new();
    let mut observed_keys: BTreeSet<(String, String)> = BTreeSet::new();
    for ((method, path), group) in groups {
        if group.statuses.is_empty() { continue; } // seen only as probe traffic
        observed_keys.insert((method.clone(), path.clone()));
        let fallback = method == "GET" && path != "/" && group.all_html_ok && !group.html_lengths.is_empty()
            && fallback_length.is_some_and(|length| group.html_lengths.iter().all(|l| *l == length));
        let row_kind = if is_asset(&path) { SurfaceKind::Asset }
            else if fallback { SurfaceKind::Fallback }
            else if method != "GET" || !group.content_type.contains("html") { SurfaceKind::Api }
            else { SurfaceKind::Page };
        let sample = group.sample.map(|(_, id)| id);
        rows.push(SurfaceEndpoint {
            auth_required: group.statuses.contains(&401) || group.statuses.contains(&403),
            statuses: group.statuses.into_iter().collect(),
            content_type: group.content_type,
            query_parameters: group.query.into_iter().collect(),
            body_parameters: sample.as_ref().and_then(|id| body_parameters.get(id)).cloned().unwrap_or_default(),
            requests: group.requests,
            sample_exchange_id: sample,
            method, path, kind: row_kind, observed: true,
        });
    }
    // A fallback path with the same shape as a declared call is not evidence the call was sent.
    for call in declared {
        let key = (call.method.clone(), path_shape(&call.path));
        let sent = observed_keys.contains(&key)
            && !rows.iter().any(|r| r.method == key.0 && r.path == key.1 && r.kind == SurfaceKind::Fallback);
        if sent || is_asset(&key.1) { continue; }
        if let Some(existing) = rows.iter_mut().find(|r| !r.observed && r.method == key.0 && r.path == key.1) {
            for name in &call.query_parameters {
                if !existing.query_parameters.contains(name) { existing.query_parameters.push(name.clone()); }
            }
            continue;
        }
        rows.push(SurfaceEndpoint {
            method: key.0, path: key.1, kind: SurfaceKind::Api, observed: false, statuses: Vec::new(),
            content_type: String::new(), query_parameters: call.query_parameters.clone(), body_parameters: Vec::new(),
            auth_required: false, requests: 0, sample_exchange_id: None,
        });
    }
    rows.sort_by(|a, b| (a.kind, !a.observed, &a.path, &a.method).cmp(&(b.kind, !b.observed, &b.path, &b.method)));

    let mut by_kind = BTreeMap::new();
    for row in &rows { *by_kind.entry(kind_name(row.kind)).or_insert(0) += 1; }
    let needle = contains.map(str::to_ascii_lowercase).filter(|n| !n.is_empty());
    let selected: Vec<SurfaceEndpoint> = rows.into_iter()
        // Without a filter the map shows what can be attacked: APIs and real pages.
        .filter(|row| match kind { Some(wanted) => row.kind == wanted, None => matches!(row.kind, SurfaceKind::Api | SurfaceKind::Page) })
        .filter(|row| needle.as_ref().is_none_or(|n| row.path.to_ascii_lowercase().contains(n) || row.method.eq_ignore_ascii_case(n)))
        .collect();
    SurfacePage {
        total: selected.len(), offset, by_kind, exchanges_read: exchanges.len(),
        incomplete: total_exchanges > exchanges.len(),
        endpoints: selected.into_iter().skip(offset).take(limit).collect(),
    }
}

/// The exchanges whose response is a script worth reading for declared calls: one per path,
/// largest first. A catch-all HTML page answers any `.js` path, so the content type decides.
pub fn script_exchange_ids(exchanges: &[ExchangeSummary], limit: usize) -> Vec<String> {
    let mut scripts: HashMap<&str, (i64, &str)> = HashMap::new();
    for summary in exchanges {
        let content_type = summary.content_type.to_ascii_lowercase();
        let named = summary.path.ends_with(".js") || summary.path.ends_with(".mjs");
        let script = summary.status_code == Some(200) && summary.method == "GET"
            && (content_type.contains("javascript") || content_type.contains("ecmascript")
                || (named && !content_type.contains("html")));
        if !script { continue; }
        let entry = scripts.entry(summary.path.as_str()).or_insert((summary.resp_len, summary.id.as_str()));
        if summary.resp_len > entry.0 { *entry = (summary.resp_len, summary.id.as_str()); }
    }
    let mut ranked: Vec<(i64, &str, &str)> = scripts.into_iter().map(|(path, (len, id))| (len, path, id)).collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
    ranked.into_iter().take(limit).map(|(_, _, id)| id.to_string()).collect()
}

/// Parameter names of a request body: top-level JSON object keys or URL-encoded form names.
pub fn request_body_parameters(raw_request: &[u8]) -> Vec<String> {
    let Some((_, offset, _)) = spidertron_core::http::find_header_end(raw_request) else { return Vec::new(); };
    let body = &raw_request[offset.min(raw_request.len())..];
    if body.is_empty() || body.len() > 64 * 1024 { return Vec::new(); }
    let mut names: Vec<String> = if let Ok(serde_json::Value::Object(map)) = serde_json::from_slice(body) {
        map.keys().cloned().collect()
    } else if let Ok(text) = std::str::from_utf8(body) {
        if text.contains('=') && !text.contains(['\n', '<', '{']) {
            text.split('&').filter_map(|pair| pair.split('=').next()).map(str::to_string).collect()
        } else { Vec::new() }
    } else { Vec::new() };
    names.retain(|name| !name.is_empty() && name.len() <= 64);
    names.dedup();
    names.truncate(24);
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use spidertron_core::attribution::ActorKind;

    fn exchange(id: &str, method: &str, path: &str, query: &str, status: u16, ctype: &str, len: i64, source: TrafficSource) -> ExchangeSummary {
        ExchangeSummary {
            id: id.into(), project_id: "p".into(), sequence_num: 0, scheme: "http".into(), host: "t".into(), port: 80,
            method: method.into(), path: path.into(), query: query.into(), http_version: "HTTP/1.1".into(),
            status_code: Some(status), content_type: ctype.into(), req_len: 0, resp_len: len, duration_ms: 1, source,
            actor_name: "a".into(), actor_kind: ActorKind::Engine, attribution_basis: Default::default(), task_id: None, parent_exchange_id: None, in_scope: true,
            intercepted: false, modified: false, is_websocket: false, tags: Vec::new(), notes: String::new(),
            error_text: String::new(), attempt_state: "completed".into(), failure_stage: String::new(),
            transforms: Vec::new(), truncated: false, created_at_ms: 0,
        }
    }

    fn fixture() -> Vec<ExchangeSummary> {
        use TrafficSource::{Crawler, Proxy, Scanner};
        vec![
            exchange("root", "GET", "/", "", 200, "text/html; charset=utf-8", 900, Crawler),
            exchange("r1", "GET", "/login", "", 200, "text/html", 900, Crawler),
            exchange("r2", "GET", "/about", "", 200, "text/html", 900, Crawler),
            exchange("r3", "GET", "/api/Users", "", 200, "text/html", 900, Crawler), // catch-all answered a declared POST path
            exchange("help", "GET", "/help", "", 200, "text/html", 4321, Crawler),
            exchange("js", "GET", "/main.js", "", 200, "application/javascript", 5000, Crawler),
            exchange("i1", "GET", "/api/items/1", "", 200, "application/json", 50, Proxy),
            exchange("i2", "GET", "/api/items/2", "", 401, "application/json", 20, Proxy),
            exchange("s1", "GET", "/rest/search", "q=apple&page=2", 200, "application/json", 80, Proxy),
            exchange("s2", "GET", "/rest/search", "q=%27&x=1", 500, "text/html", 300, Scanner),
            exchange("l1", "POST", "/rest/login", "", 401, "application/json", 30, Proxy),
            exchange("p1", "GET", "/probe-only", "z=1", 404, "text/html", 10, Scanner),
        ]
    }

    #[test]
    fn history_folds_into_typed_rows_with_shapes_parameters_and_auth() {
        let bodies = HashMap::from([("l1".to_string(), vec!["email".to_string(), "password".to_string()])]);
        let declared = vec![
            JsEndpointCall { method: "POST".into(), path: "/api/Users".into(), query_parameters: vec![] },
            JsEndpointCall { method: "GET".into(), path: "/rest/search".into(), query_parameters: vec!["q".into()] },
            JsEndpointCall { method: "DELETE".into(), path: "/api/items/{id}".into(), query_parameters: vec![] },
            JsEndpointCall { method: "DELETE".into(), path: "/api/items/7".into(), query_parameters: vec![] },
        ];
        let page = agent_surface(&fixture(), 12, &bodies, &declared, None, None, 0, 50);
        let view: Vec<(&str, &str, bool)> = page.endpoints.iter().map(|e| (e.method.as_str(), e.path.as_str(), e.observed)).collect();
        assert_eq!(view, [
            ("GET", "/api/items/{id}", true), ("POST", "/rest/login", true), ("GET", "/rest/search", true),
            ("POST", "/api/Users", false), ("DELETE", "/api/items/{id}", false),
            ("GET", "/", true), ("GET", "/help", true),
        ]);
        let items = &page.endpoints[0];
        assert_eq!((items.statuses.as_slice(), items.auth_required, items.requests, items.sample_exchange_id.as_deref()),
                   ([200u16, 401].as_slice(), true, 2, Some("i1")));
        let login = &page.endpoints[1];
        assert_eq!((login.body_parameters.as_slice(), login.auth_required), (["email".to_string(), "password".to_string()].as_slice(), true));
        // Probe traffic adds to the request count but not to statuses or parameters.
        let search = &page.endpoints[2];
        assert_eq!((search.statuses.as_slice(), search.query_parameters.as_slice(), search.requests),
                   ([200u16].as_slice(), ["page".to_string(), "q".to_string()].as_slice(), 2));
        assert_eq!(page.by_kind, BTreeMap::from([("api", 5), ("asset", 1), ("fallback", 3), ("page", 2)]));
        assert!(!page.incomplete && page.total == 7);
    }

    #[test]
    fn filters_paging_and_completeness() {
        let rows = fixture();
        let fallback = agent_surface(&rows, 12, &HashMap::new(), &[], Some(SurfaceKind::Fallback), None, 0, 50);
        assert_eq!(fallback.endpoints.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), ["/about", "/api/Users", "/login"]);
        let assets = agent_surface(&rows, 12, &HashMap::new(), &[], Some(SurfaceKind::Asset), None, 0, 50);
        assert_eq!(assets.total, 1);
        let search = agent_surface(&rows, 500, &HashMap::new(), &[], None, Some("SEARCH"), 0, 50);
        assert_eq!((search.total, search.incomplete), (1, true));
        let posts = agent_surface(&rows, 12, &HashMap::new(), &[], None, Some("post"), 0, 50);
        assert_eq!(posts.endpoints[0].path, "/rest/login");
        let second = agent_surface(&rows, 12, &HashMap::new(), &[], None, None, 1, 1);
        assert_eq!((second.total, second.endpoints.len(), second.endpoints[0].path.as_str()), (5, 1, "/rest/login"));
        // Two pages of equal length are not enough to call a document a catch-all.
        let two = vec![rows[0].clone(), rows[1].clone()];
        assert_eq!(agent_surface(&two, 2, &HashMap::new(), &[], None, None, 0, 50).by_kind.get("fallback"), None);
    }

    #[test]
    fn shapes_and_body_parameters() {
        assert_eq!(path_shape("/api/items/42/"), "/api/items/{id}");
        assert_eq!(path_shape("/u/0123456789abcdef0123/x"), "/u/{id}/x");
        assert_eq!(path_shape("/v2/items"), "/v2/items");
        assert_eq!(path_shape("/"), "/");
        let json = b"POST /l HTTP/1.1\r\nHost: t\r\n\r\n{\"email\":\"a\",\"password\":\"b\",\"n\":{\"x\":1}}";
        assert_eq!(request_body_parameters(json), ["email", "n", "password"]);
        let form = b"POST /l HTTP/1.1\r\nHost: t\r\n\r\nuser=a&pass=b";
        assert_eq!(request_body_parameters(form), ["user", "pass"]);
        for other in [&b"POST /l HTTP/1.1\r\nHost: t\r\n\r\n<xml a=\"1\"/>"[..], b"POST /l HTTP/1.1\r\nHost: t\r\n\r\n[1,2]", b"GET / HTTP/1.1\r\n\r\n", b"junk"] {
            assert!(request_body_parameters(other).is_empty());
        }
    }
    #[test]
    fn scripts_are_chosen_by_content_type_and_size_not_by_name() {
        use TrafficSource::Crawler;
        // A catch-all page answers every `.js` path under a client-side route.
        let mut exchanges: Vec<ExchangeSummary> = (0..30)
            .map(|n| exchange(&format!("f{n}"), "GET", &format!("/route{n}/main.js"), "", 200, "text/html; charset=utf-8", 900, Crawler))
            .collect();
        exchanges.push(exchange("small", "GET", "/polyfills.js", "", 200, "application/javascript", 300, Crawler));
        exchanges.push(exchange("bundle", "GET", "/main.js", "", 200, "application/javascript; charset=UTF-8", 90_000, Crawler));
        exchanges.push(exchange("older", "GET", "/main.js", "", 200, "application/javascript", 100, Crawler));
        exchanges.push(exchange("plain", "GET", "/legacy.js", "", 200, "text/plain", 500, Crawler));
        exchanges.push(exchange("typed", "GET", "/api/loader", "", 200, "text/javascript", 400, Crawler));
        exchanges.push(exchange("missing", "GET", "/gone.js", "", 404, "application/javascript", 50_000, Crawler));
        exchanges.push(exchange("posted", "POST", "/upload.js", "", 200, "application/javascript", 50_000, Crawler));
        assert_eq!(script_exchange_ids(&exchanges, 20), ["bundle", "plain", "typed", "small"]);
        assert_eq!(script_exchange_ids(&exchanges, 2), ["bundle", "plain"]);
    }
}
