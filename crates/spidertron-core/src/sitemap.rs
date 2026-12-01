use crate::scope::{is_in_scope, ScopeRule, ScopeRuleType};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SiteMapNodeKind {
    Host,
    Directory,
    Endpoint,
}

#[derive(Debug, Clone)]
pub struct SiteMapExchangeInput {
    pub id: String,
    pub sequence_num: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub query: String,
    pub status_code: Option<u16>,
    pub content_type: String,
    pub resp_len: i64,
    pub in_scope: bool,
    pub is_websocket: bool,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct SiteMapFindingInput {
    pub exchange_id: Option<String>,
    pub severity: String,
    pub status: String,
}

#[derive(Debug, Clone, Default)]
pub struct SiteMapOptions {
    pub in_scope_only: bool,
    pub host_filter: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiteMapNode {
    pub id: String,
    pub kind: SiteMapNodeKind,
    pub label: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub in_scope: bool,
    pub request_count: usize,
    pub methods: Vec<String>,
    pub status_codes: Vec<u16>,
    pub content_types: Vec<String>,
    pub latest_exchange_id: Option<String>,
    pub latest_status_code: Option<u16>,
    pub latest_seen_ms: i64,
    pub finding_count: usize,
    pub max_severity: Option<String>,
    pub subtree_exchange_count: usize,
    pub subtree_finding_count: usize,
    pub subtree_max_severity: Option<String>,
    pub has_params: bool,
    pub has_websockets: bool,
    pub children: Vec<SiteMapNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiteMapTree {
    pub total_hosts: usize,
    pub total_nodes: usize,
    pub total_exchanges: usize,
    pub total_findings: usize,
    pub roots: Vec<SiteMapNode>,
}

/// Normalize a URL path into canonical hierarchical form (`"/"`, `"/api"`, `"/api/v1/users"`).
pub fn normalize_sitemap_path(raw: &str) -> String {
    let without_frag = raw.split('#').next().unwrap_or(raw);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let segs: Vec<&str> = without_query
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

/// Check whether `path` is equal to `prefix` or a descendant segment beneath `prefix`.
pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let norm_path = normalize_sitemap_path(path);
    let norm_prefix = normalize_sitemap_path(prefix);
    if norm_prefix == "/" {
        return true;
    }
    norm_path == norm_prefix
        || norm_path
            .strip_prefix(&norm_prefix)
            .map(|rest| rest.starts_with('/'))
            .unwrap_or(false)
}

pub fn format_origin_label(scheme: &str, host: &str, port: u16) -> String {
    let is_default = (scheme.eq_ignore_ascii_case("http") && port == 80)
        || (scheme.eq_ignore_ascii_case("https") && port == 443);
    if is_default {
        format!("{}://{}", scheme.to_ascii_lowercase(), host)
    } else {
        format!("{}://{}:{}", scheme.to_ascii_lowercase(), host, port)
    }
}

fn severity_rank(sev: &str) -> u8 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}

fn max_severity(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(sa), Some(sb)) => {
            if severity_rank(&sa) >= severity_rank(&sb) {
                Some(sa)
            } else {
                Some(sb)
            }
        }
    }
}

fn simplify_content_type(raw: &str) -> Option<String> {
    let base = raw.split(';').next().unwrap_or("").trim();
    if base.is_empty() {
        None
    } else {
        Some(base.to_ascii_lowercase())
    }
}

struct NodeBuilder {
    id: String,
    kind: SiteMapNodeKind,
    label: String,
    scheme: String,
    host: String,
    port: u16,
    path: String,
    in_scope: bool,
    request_count: usize,
    methods: BTreeSet<String>,
    status_codes: BTreeSet<u16>,
    content_types: BTreeSet<String>,
    latest_exchange_id: Option<String>,
    latest_status_code: Option<u16>,
    latest_seen_ms: i64,
    latest_seq: i64,
    finding_count: usize,
    max_severity: Option<String>,
    has_params: bool,
    has_websockets: bool,
    children: BTreeMap<String, NodeBuilder>,
}

impl NodeBuilder {
    fn new(
        kind: SiteMapNodeKind,
        label: String,
        scheme: String,
        host: String,
        port: u16,
        path: String,
        in_scope: bool,
    ) -> Self {
        let id = format!("{scheme}://{host}:{port}{path}");
        Self {
            id,
            kind,
            label,
            scheme,
            host,
            port,
            path,
            in_scope,
            request_count: 0,
            methods: BTreeSet::new(),
            status_codes: BTreeSet::new(),
            content_types: BTreeSet::new(),
            latest_exchange_id: None,
            latest_status_code: None,
            latest_seen_ms: 0,
            latest_seq: -1,
            finding_count: 0,
            max_severity: None,
            has_params: false,
            has_websockets: false,
            children: BTreeMap::new(),
        }
    }

    fn record_exchange(
        &mut self,
        ex: &SiteMapExchangeInput,
        ex_findings: Option<&(usize, Option<String>)>,
        in_scope: bool,
    ) {
        self.request_count += 1;
        if in_scope {
            self.in_scope = true;
        }
        if !ex.method.is_empty() {
            self.methods.insert(ex.method.to_ascii_uppercase());
        }
        if let Some(code) = ex.status_code {
            self.status_codes.insert(code);
        }
        if let Some(ct) = simplify_content_type(&ex.content_type) {
            self.content_types.insert(ct);
        }
        if !ex.query.is_empty() {
            self.has_params = true;
        }
        if ex.is_websocket {
            self.has_websockets = true;
        }
        if ex.created_at_ms > self.latest_seen_ms
            || (ex.created_at_ms == self.latest_seen_ms && ex.sequence_num >= self.latest_seq)
        {
            self.latest_seen_ms = ex.created_at_ms;
            self.latest_seq = ex.sequence_num;
            self.latest_exchange_id = Some(ex.id.clone());
            self.latest_status_code = ex.status_code;
        }
        if let Some((f_count, f_max)) = ex_findings {
            self.finding_count += *f_count;
            self.max_severity = max_severity(self.max_severity.clone(), f_max.clone());
        }
    }

    fn finalize(self) -> (SiteMapNode, usize) {
        let mut finalized_children = Vec::with_capacity(self.children.len());
        let mut child_node_count = 0usize;
        let mut sub_exchanges = self.request_count;
        let mut sub_findings = self.finding_count;
        let mut sub_sev = self.max_severity.clone();
        let mut any_child_in_scope = self.in_scope;

        for (_, child_builder) in self.children {
            let (child_node, count) = child_builder.finalize();
            child_node_count += count;
            sub_exchanges += child_node.subtree_exchange_count;
            sub_findings += child_node.subtree_finding_count;
            sub_sev = max_severity(sub_sev, child_node.subtree_max_severity.clone());
            if child_node.in_scope {
                any_child_in_scope = true;
            }
            finalized_children.push(child_node);
        }

        // Directories first, then endpoints, sorted case-insensitively by label.
        finalized_children.sort_by(|a, b| {
            let rank = |k: SiteMapNodeKind| match k {
                SiteMapNodeKind::Host => 0,
                SiteMapNodeKind::Directory => 1,
                SiteMapNodeKind::Endpoint => 2,
            };
            rank(a.kind)
                .cmp(&rank(b.kind))
                .then_with(|| a.label.to_ascii_lowercase().cmp(&b.label.to_ascii_lowercase()))
                .then_with(|| a.label.cmp(&b.label))
        });

        let kind = match self.kind {
            SiteMapNodeKind::Host => SiteMapNodeKind::Host,
            _ if !finalized_children.is_empty() => SiteMapNodeKind::Directory,
            _ => SiteMapNodeKind::Endpoint,
        };

        let node = SiteMapNode {
            id: self.id,
            kind,
            label: self.label,
            scheme: self.scheme,
            host: self.host,
            port: self.port,
            path: self.path,
            in_scope: any_child_in_scope,
            request_count: self.request_count,
            methods: self.methods.into_iter().collect(),
            status_codes: self.status_codes.into_iter().collect(),
            content_types: self.content_types.into_iter().collect(),
            latest_exchange_id: self.latest_exchange_id,
            latest_status_code: self.latest_status_code,
            latest_seen_ms: self.latest_seen_ms,
            finding_count: self.finding_count,
            max_severity: self.max_severity,
            subtree_exchange_count: sub_exchanges,
            subtree_finding_count: sub_findings,
            subtree_max_severity: sub_sev,
            has_params: self.has_params,
            has_websockets: self.has_websockets,
            children: finalized_children,
        };

        (node, 1 + child_node_count)
    }
}

/// Incremental tree builder. Its memory grows with distinct Site Map nodes and
/// linked findings, rather than with the number of recorded exchanges.
pub struct SiteMapBuilder<'a> {
    findings_by_exchange: HashMap<&'a str, (usize, Option<String>)>,
    scope_rules: &'a [ScopeRule],
    in_scope_only: bool,
    host_filter_lower: Option<String>,
    has_include_rules: bool,
    has_any_enabled_rules: bool,
    roots_map: BTreeMap<(String, u16, String), NodeBuilder>,
}

impl<'a> SiteMapBuilder<'a> {
    pub fn new(
        findings: &'a [SiteMapFindingInput],
        scope_rules: &'a [ScopeRule],
        opts: &SiteMapOptions,
    ) -> Self {
        let mut findings_by_exchange: HashMap<&str, (usize, Option<String>)> = HashMap::new();
        for f in findings {
            if matches!(
                f.status.trim().to_ascii_lowercase().as_str(),
                "false_positive" | "fixed"
            ) {
                continue;
            }
            let Some(ref eid) = f.exchange_id else {
                continue;
            };
            let entry = findings_by_exchange
                .entry(eid.as_str())
                .or_insert_with(|| (0, None));
            entry.0 += 1;
            entry.1 = max_severity(entry.1.clone(), Some(f.severity.to_ascii_lowercase()));
        }
        Self {
            findings_by_exchange,
            scope_rules,
            in_scope_only: opts.in_scope_only,
            host_filter_lower: opts
                .host_filter
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty()),
            has_include_rules: scope_rules
                .iter()
                .any(|r| r.enabled && r.rule_type == ScopeRuleType::Include),
            has_any_enabled_rules: scope_rules.iter().any(|r| r.enabled),
            roots_map: BTreeMap::new(),
        }
    }

    pub fn record_exchange(&mut self, ex: &SiteMapExchangeInput) {
        let scheme = ex.scheme.to_ascii_lowercase();
        let host = ex.host.trim().to_ascii_lowercase();
        if host.is_empty() {
            return;
        }
        if let Some(ref hf) = self.host_filter_lower {
            if !host.contains(hf) {
                return;
            }
        }

        let norm_path = normalize_sitemap_path(&ex.path);
        let live_in_scope = if self.has_include_rules {
            is_in_scope(self.scope_rules, &scheme, &host, ex.port, &norm_path, false)
        } else if self.has_any_enabled_rules {
            is_in_scope(self.scope_rules, &scheme, &host, ex.port, &norm_path, true)
        } else {
            false
        };

        if self.in_scope_only && !live_in_scope {
            return;
        }

        let root_in_scope = if self.has_include_rules {
            is_in_scope(self.scope_rules, &scheme, &host, ex.port, "/", false)
        } else if self.has_any_enabled_rules {
            is_in_scope(self.scope_rules, &scheme, &host, ex.port, "/", true)
        } else {
            false
        };

        let root_key = (host.clone(), ex.port, scheme.clone());
        let root = self.roots_map.entry(root_key).or_insert_with(|| {
            NodeBuilder::new(
                SiteMapNodeKind::Host,
                format_origin_label(&scheme, &host, ex.port),
                scheme.clone(),
                host.clone(),
                ex.port,
                "/".to_string(),
                root_in_scope,
            )
        });

        let ex_findings = self.findings_by_exchange.get(ex.id.as_str());
        let segments: Vec<&str> = norm_path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();

        if segments.is_empty() {
            root.record_exchange(ex, ex_findings, live_in_scope);
        } else {
            let mut cur = root;
            let mut running_path = String::new();
            for (idx, seg) in segments.iter().enumerate() {
                running_path.push('/');
                running_path.push_str(seg);
                let is_last = idx + 1 == segments.len();
                let seg_in_scope = if self.has_include_rules {
                    is_in_scope(self.scope_rules, &scheme, &host, ex.port, &running_path, false)
                } else if self.has_any_enabled_rules {
                    is_in_scope(self.scope_rules, &scheme, &host, ex.port, &running_path, true)
                } else {
                    false
                };
                let child_kind = if is_last {
                    SiteMapNodeKind::Endpoint
                } else {
                    SiteMapNodeKind::Directory
                };
                cur = cur
                    .children
                    .entry((*seg).to_string())
                    .or_insert_with(|| {
                        NodeBuilder::new(
                            child_kind,
                            (*seg).to_string(),
                            scheme.clone(),
                            host.clone(),
                            ex.port,
                            running_path.clone(),
                            seg_in_scope,
                        )
                    });
                if is_last {
                    cur.record_exchange(ex, ex_findings, live_in_scope);
                }
            }
        }
    }

    pub fn finish(self) -> SiteMapTree {
        let mut roots = Vec::with_capacity(self.roots_map.len());
        let mut total_nodes = 0usize;
        let mut total_exchanges = 0usize;
        let mut total_findings = 0usize;

        for (_, builder) in self.roots_map {
            let (node, count) = builder.finalize();
            total_nodes += count;
            total_exchanges += node.subtree_exchange_count;
            total_findings += node.subtree_finding_count;
            roots.push(node);
        }

        // Sort in-scope hosts first, then alphabetically by host/port/scheme.
        roots.sort_by(|a, b| {
            b.in_scope
                .cmp(&a.in_scope)
                .then_with(|| a.host.cmp(&b.host))
                .then_with(|| a.port.cmp(&b.port))
                .then_with(|| a.scheme.cmp(&b.scheme))
        });

        SiteMapTree {
            total_hosts: roots.len(),
            total_nodes,
            total_exchanges,
            total_findings,
            roots,
        }
    }
}

/// Build a hierarchical host -> directory -> endpoint Site Map tree from project exchanges,
/// active findings, and live scope rules.
pub fn build_site_map(
    exchanges: &[SiteMapExchangeInput],
    findings: &[SiteMapFindingInput],
    scope_rules: &[ScopeRule],
    opts: &SiteMapOptions,
) -> SiteMapTree {
    let mut builder = SiteMapBuilder::new(findings, scope_rules, opts);
    for exchange in exchanges {
        builder.record_exchange(exchange);
    }
    builder.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(
        id: &str,
        seq: i64,
        scheme: &str,
        host: &str,
        port: u16,
        method: &str,
        path: &str,
        query: &str,
        status: Option<u16>,
    ) -> SiteMapExchangeInput {
        SiteMapExchangeInput {
            id: id.into(),
            sequence_num: seq,
            scheme: scheme.into(),
            host: host.into(),
            port,
            method: method.into(),
            path: path.into(),
            query: query.into(),
            status_code: status,
            content_type: "text/html; charset=utf-8".into(),
            resp_len: 120,
            in_scope: true,
            is_websocket: false,
            created_at_ms: 1000 + seq,
        }
    }

    fn scope_rule(rt: ScopeRuleType, host: &str, path: Option<&str>) -> ScopeRule {
        ScopeRule {
            id: "r1".into(),
            project_id: "p1".into(),
            rule_type: rt,
            scheme: None,
            host_pattern: host.into(),
            port: None,
            path_pattern: path.map(|s| s.into()),
            is_regex: false,
            enabled: true,
            priority: 0,
        }
    }

    #[test]
    fn incremental_pages_match_one_shot_tree_with_findings_and_scope() {
        let exchanges = vec![
            ex("old", 1, "https", "app.example.local", 443, "GET", "/deep/older", "q=1", Some(200)),
            ex("new", 2, "https", "app.example.local", 443, "POST", "/deep/newer", "", Some(201)),
            ex("other", 3, "https", "other.local", 443, "GET", "/outside", "", Some(200)),
        ];
        let findings = vec![SiteMapFindingInput {
            exchange_id: Some("old".into()), severity: "high".into(), status: "open".into(),
        }];
        let rules = vec![scope_rule(ScopeRuleType::Include, "app.example.local", None)];
        let opts = SiteMapOptions { in_scope_only: true, host_filter: None };
        let expected = build_site_map(&exchanges, &findings, &rules, &opts);
        let mut builder = SiteMapBuilder::new(&findings, &rules, &opts);
        for page in exchanges.rchunks(2) {
            for exchange in page.iter().rev() {
                builder.record_exchange(exchange);
            }
        }
        assert_eq!(builder.finish(), expected);
        assert_eq!(expected.total_exchanges, 2);
        assert_eq!(expected.total_findings, 1);
    }

    #[test]
    fn builds_hierarchy_promotes_directories_and_rolls_up_findings() {
        let exchanges = vec![
            ex("e1", 1, "https", "app.example.local", 443, "GET", "/", "", Some(200)),
            ex("e2", 2, "https", "app.example.local", 443, "GET", "/api/users", "role=admin", Some(200)),
            ex("e3", 3, "https", "app.example.local", 443, "POST", "/api/users/42/", "", Some(201)),
            ex("e4", 4, "http", "127.0.0.1", 8080, "GET", "/health", "", Some(200)),
        ];
        let findings = vec![
            SiteMapFindingInput {
                exchange_id: Some("e2".into()),
                severity: "medium".into(),
                status: "open".into(),
            },
            SiteMapFindingInput {
                exchange_id: Some("e3".into()),
                severity: "high".into(),
                status: "confirmed".into(),
            },
            SiteMapFindingInput {
                exchange_id: Some("e1".into()),
                severity: "critical".into(),
                status: "false_positive".into(),
            },
        ];
        let rules = vec![scope_rule(ScopeRuleType::Include, "app.example.local", None)];

        let tree = build_site_map(&exchanges, &findings, &rules, &SiteMapOptions::default());
        assert_eq!(tree.total_hosts, 2);
        assert_eq!(tree.total_exchanges, 4);
        assert_eq!(tree.total_findings, 2); // false_positive ignored

        // In-scope host sorted first, default port omitted in label
        let app = &tree.roots[0];
        assert_eq!(app.label, "https://app.example.local");
        assert!(app.in_scope);
        assert_eq!(app.request_count, 1);
        assert_eq!(app.subtree_exchange_count, 3);
        assert_eq!(app.subtree_finding_count, 2);
        assert_eq!(app.subtree_max_severity.as_deref(), Some("high"));

        // `/api` -> `/api/users` (promoted to Directory because `/api/users/42` exists)
        assert_eq!(app.children.len(), 1);
        let api = &app.children[0];
        assert_eq!(api.kind, SiteMapNodeKind::Directory);
        assert_eq!(api.path, "/api");
        assert_eq!(api.request_count, 0);
        assert_eq!(api.subtree_exchange_count, 2);

        let users = &api.children[0];
        assert_eq!(users.kind, SiteMapNodeKind::Directory);
        assert_eq!(users.path, "/api/users");
        assert_eq!(users.request_count, 1);
        assert!(users.has_params);
        assert_eq!(users.finding_count, 1);
        assert_eq!(users.subtree_finding_count, 2);
        assert_eq!(users.subtree_max_severity.as_deref(), Some("high"));

        let user42 = &users.children[0];
        assert_eq!(user42.kind, SiteMapNodeKind::Endpoint);
        assert_eq!(user42.path, "/api/users/42");
        assert_eq!(user42.methods, vec!["POST"]);

        // Second host keeps non-default port in label
        let local = &tree.roots[1];
        assert_eq!(local.label, "http://127.0.0.1:8080");
        assert!(!local.in_scope);
    }

    #[test]
    fn filters_by_in_scope_and_host() {
        let exchanges = vec![
            ex("e1", 1, "https", "a.local", 443, "GET", "/ok", "", Some(200)),
            ex("e2", 2, "https", "a.local", 443, "GET", "/logout", "", Some(302)),
            ex("e3", 3, "https", "b.local", 443, "GET", "/", "", Some(200)),
        ];
        let rules = vec![
            scope_rule(ScopeRuleType::Include, "a.local", None),
            scope_rule(ScopeRuleType::Exclude, "a.local", Some("/logout*")),
        ];

        let scoped = build_site_map(
            &exchanges,
            &[],
            &rules,
            &SiteMapOptions {
                in_scope_only: true,
                host_filter: None,
            },
        );
        assert_eq!(scoped.total_hosts, 1);
        assert_eq!(scoped.total_exchanges, 1);
        assert_eq!(scoped.roots[0].children.len(), 1);
        assert_eq!(scoped.roots[0].children[0].path, "/ok");

        let by_host = build_site_map(
            &exchanges,
            &[],
            &rules,
            &SiteMapOptions {
                in_scope_only: false,
                host_filter: Some("b.loc".into()),
            },
        );
        assert_eq!(by_host.total_hosts, 1);
        assert_eq!(by_host.roots[0].host, "b.local");
    }

    #[test]
    fn path_prefix_matching_respects_segment_boundaries() {
        assert!(path_matches_prefix("/api", "/api"));
        assert!(path_matches_prefix("/api/users", "/api"));
        assert!(path_matches_prefix("/api/users/", "/api/"));
        assert!(!path_matches_prefix("/apiv2", "/api"));
        assert!(path_matches_prefix("/anything", "/"));
    }
}
