//! An agent-oriented view of findings.
//!
//! Stored findings are written for a human triage table. An automated agent needs the same
//! facts in a fixed shape: what kind of weakness, where exactly, how far it has been
//! verified, whether sending requests can exploit it at all, and what to do next. This
//! module derives that view from the stored record and its linked exchange. It never
//! invents evidence: the lifecycle reflects only what the check that created the finding
//! did and what an operator recorded afterwards.

use serde::Serialize;
use spidertron_store::FindingRecord;
use std::collections::BTreeMap;

/// How a finding can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Actionability {
    /// An input was shown to influence server behaviour; a crafted request may exploit it.
    ExploitLead,
    /// Something that should not be reachable is; fetch and read it.
    Exposure,
    /// A missing protection. Sending requests to the target cannot exploit it on its own.
    Hardening,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AgentTarget {
    pub method: Option<String>,
    pub path: Option<String>,
    pub parameter: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentFinding {
    pub finding_id: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub rule_id: String,
    pub title: String,
    /// suspected, tested, confirmed, refuted or fixed.
    pub status: &'static str,
    pub confidence: f32,
    pub severity: String,
    pub actionability: Actionability,
    pub target: AgentTarget,
    pub evidence_exchange_id: Option<String>,
    pub evidence: String,
    pub why_it_matters: &'static str,
    pub unknown: &'static str,
    pub next_actions: Vec<&'static str>,
    /// Findings with the same type, endpoint and parameter folded into this one.
    pub occurrences: usize,
    pub other_finding_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentFindingsPage {
    pub total: usize,
    pub offset: usize,
    pub by_actionability: BTreeMap<&'static str, usize>,
    pub findings: Vec<AgentFinding>,
}

struct Profile {
    kind: &'static str,
    actionability: Actionability,
    why: &'static str,
    unknown: &'static str,
    next: &'static [&'static str],
}

const SQLI_NEXT: &[&str] = &[
    "Read the probe exchange: an error message or changed result shows how the input is placed in the query.",
    "In the same parameter, send a value that closes the string and comments out the rest of the query, then compare with the baseline response.",
    "If more rows or an authenticated response come back, the injection is exploitable; use UNION SELECT with a matching column count to read other tables.",
    "Test other inputs of the same kind (login, search, filters) with scan_request; one injectable query often means more.",
];

fn profile(rule_id: &str) -> Profile {
    let p = |kind, actionability, why, unknown, next| Profile { kind, actionability, why, unknown, next };
    use Actionability::*;
    match rule_id {
        "active.sql_union_marker_extraction" => p("sql_union_extraction", ExploitLead,
            "The scanner's own random values came back through a UNION SELECT on this parameter, so the query can return data from other tables.",
            "Which tables and columns exist; the check proved the mechanism, not any particular data.",
            &["Take the value template from the evidence. Replace a returned column's placeholder with an expression, the others with constants.",
              "List tables first: in SQLite select name or sql FROM sqlite_master; elsewhere use information_schema.tables.",
              "Then select the columns you need FROM that table, before the trailing comment. URL-encode the whole value."]),
        r if r.contains("sqli") || r.contains("sql_error") => p("sql_injection", ExploitLead,
            "User input reaches a database query. Injection can bypass logins and read or change stored data.",
            "Whether the input can change the query's meaning; a syntax error or response difference alone is not proof of data access.", SQLI_NEXT),
        "active.reflected_html_marker" => p("reflected_input", ExploitLead,
            "Input is returned in an HTML response without encoding, which can allow script injection in a victim's browser.",
            "Whether a script actually executes; that needs a browser, and a content security policy may block it.",
            &["Read the probe exchange to see where the marker lands in the HTML.",
              "Send a payload suited to that position (an element with an event handler, or an iframe with a javascript: URL) and check that it is returned unencoded."]),
        "active.header_injection_check" => p("header_injection", ExploitLead,
            "Input reaches response headers, which can allow response splitting or cookie setting.",
            "Whether line breaks survive; many servers strip them.",
            &["Replay the probe and check whether a new header line appears in the raw response."]),
        r if r.contains("path_traversal") => p("path_traversal", ExploitLead,
            "A file path is built from input, so files outside the intended directory may be readable.",
            "Which files the process can read and whether encoding tricks are needed for other paths.",
            &["Replay the probe exchange to see the file content.", "Request other sensitive files through the same parameter."]),
        r if r.contains("open_redirect") || r.contains("redirect_influence") => p("open_redirect", ExploitLead,
            "The server redirects to an address taken from the request.",
            "Whether an allowlist exists that can be bypassed by embedding an allowed address in the value.",
            &["Send the redirect parameter with an external address and check the Location header.",
              "If it is rejected, include an allowed address as a query or fragment of your own address."]),
        r if r.contains("template_arithmetic") => p("template_injection", ExploitLead,
            "Input is evaluated by a server-side template engine, which often leads to code execution.",
            "Which engine evaluates the expression and what it exposes.",
            &["Replay the probe and confirm the evaluated result.", "Try expressions that reveal the engine before attempting anything stronger."]),
        r if r.contains("shell_arithmetic") => p("command_injection", ExploitLead,
            "Input reaches a shell command.", "Which commands are available and what the process may do.",
            &["Replay the probe and confirm the shell output appears in the response."]),
        r if r.contains("oast_url_fetch") => p("server_side_request_forgery", ExploitLead,
            "The server fetched an address supplied in the request.", "Which internal addresses are reachable from the server.",
            &["Point the same parameter at internal addresses and compare responses."]),
        r if r.contains("cors") => p("cors_misconfiguration", ExploitLead,
            "Another origin may read authenticated responses in a victim's browser.",
            "Whether any sensitive endpoint returns the permissive headers together with credentials.",
            &["Send an authenticated request with an arbitrary Origin header and check the response headers."]),
        "passive.directory_listing" => p("directory_listing", Exposure,
            "The server lists a directory's files, which often include backups, logs or documents not meant to be public.",
            "Which listed files are readable and what they contain.",
            &["Read the linked exchange for the file names.", "Request each listed file; note any that are refused, because the block may be bypassable."]),
        "passive.verbose_error" => p("verbose_error", Exposure,
            "An unhandled error reveals internals such as file paths, queries or library versions.",
            "Whether the failing input can be shaped into an injection.",
            &["Read the error text in the linked exchange.", "Run scan_request on the request that caused it."]),
        "passive.jwt_alg_none" => p("weak_token", ExploitLead,
            "A token without a signature can be forged.", "Whether the server accepts a modified unsigned token.",
            &["Change a claim in the token, keep the algorithm none, and send it."]),
        r if r.contains("exposed_") || r.contains("leaked_") || r.contains("secrets_and_disclosures") || r.contains("embedded_source_map") =>
            p("information_exposure", Exposure,
              "A file or value that should be private is served to anyone.",
              "Whether the exposed value is still valid or useful.",
              &["Read the linked exchange for the exposed content.", "Use any credential, key or path it reveals in a follow-up request."]),
        "passive.cleartext_password_form" | "passive.cleartext_cookie" | "passive.cleartext_http" => p("cleartext_transport", Hardening,
            "Traffic can be read by someone on the network path.",
            "Nothing that sending requests to the target can show.", &[]),
        "passive.insecure_cookie" | "passive.rejected_cookie_attributes" => p("cookie_flags", Hardening,
            "A cookie lacks a protective attribute.", "Nothing that sending requests to the target can show.", &[]),
        "passive.server_version_disclosure" => p("version_disclosure", Hardening,
            "The server names its software version, which helps look up known flaws.",
            "Whether that version has a flaw reachable here.", &[]),
        r if r.starts_with("passive.") => p("missing_protection", Hardening,
            "A browser-side protection or caching rule is missing or weak.",
            "Nothing that sending requests to the target can show.", &[]),
        _ => p("other", ExploitLead, "Reported by a check without an agent profile.", "See the finding's description.",
               &["Read the linked exchange."]),
    }
}

fn lifecycle(finding: &FindingRecord) -> &'static str {
    match finding.status.as_str() {
        "confirmed" => "confirmed",
        "false_positive" => "refuted",
        "fixed" => "fixed",
        // An active check sent a probe and compared it with a baseline. A passive check only
        // matched a pattern in traffic it did not cause.
        _ if finding.rule_id.starts_with("active.") => "tested",
        _ => "suspected",
    }
}

fn confidence(finding: &FindingRecord, status: &str) -> f32 {
    let base: f32 = match finding.confidence.to_ascii_lowercase().as_str() {
        "high" | "certain" | "firm" => 0.9,
        "medium" | "tentative" => 0.6,
        "low" => 0.3,
        _ => 0.5,
    };
    match status {
        "confirmed" => base.max(0.95),
        "refuted" => 0.0,
        _ => base,
    }
}

/// The parameter an active check names in its description (``parameter `q` ``).
fn parameter(finding: &FindingRecord) -> Option<String> {
    let text = &finding.description;
    let start = text.find("parameter `")? + "parameter `".len();
    let rest = &text[start..];
    let end = rest.find('`')?;
    let name = &rest[..end];
    (!name.is_empty() && name.len() <= 128).then(|| name.to_string())
}

fn severity_rank(severity: &str) -> u8 {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => 0, "high" => 1, "medium" => 2, "low" => 3, _ => 4,
    }
}

/// Build the ordered, deduplicated agent view. `targets` maps exchange ids to (method, path).
pub fn agent_findings(
    findings: &[FindingRecord],
    targets: &std::collections::HashMap<String, (String, String)>,
    filter: Option<Actionability>,
    offset: usize,
    limit: usize,
) -> AgentFindingsPage {
    let mut grouped: BTreeMap<(Actionability, u8, &'static str, String, String, String), AgentFinding> = BTreeMap::new();
    // Oldest first, so the representative of a group is its first sighting and ids are stable.
    let mut ordered: Vec<&FindingRecord> = findings.iter().collect();
    ordered.sort_by(|a, b| (a.created_at_ms, &a.id).cmp(&(b.created_at_ms, &b.id)));
    for finding in ordered {
        let profile = profile(&finding.rule_id);
        let status = lifecycle(finding);
        let (method, path) = finding.exchange_id.as_ref().and_then(|id| targets.get(id)).cloned().unzip();
        let parameter = parameter(finding);
        // Hardening findings describe the site, not one page: fold them per type.
        let (group_path, group_parameter) = if profile.actionability == Actionability::Hardening {
            (String::new(), String::new())
        } else {
            (path.clone().unwrap_or_default(), parameter.clone().unwrap_or_default())
        };
        let key = (profile.actionability, severity_rank(&finding.severity), profile.kind,
                   method.clone().unwrap_or_default(), group_path, group_parameter);
        if let Some(existing) = grouped.get_mut(&key) {
            existing.occurrences += 1;
            if existing.other_finding_ids.len() < 10 {
                existing.other_finding_ids.push(finding.id.clone());
            }
            // The strongest verification state in the group wins.
            if status == "confirmed" { existing.status = "confirmed"; existing.confidence = existing.confidence.max(0.95); }
            continue;
        }
        grouped.insert(key, AgentFinding {
            finding_id: finding.id.clone(),
            kind: profile.kind,
            rule_id: finding.rule_id.clone(),
            title: finding.title.clone(),
            status,
            confidence: confidence(finding, status),
            severity: finding.severity.clone(),
            actionability: profile.actionability,
            target: AgentTarget { method, path, parameter },
            evidence_exchange_id: finding.exchange_id.clone(),
            evidence: finding.evidence.chars().take(400).collect(),
            why_it_matters: profile.why,
            unknown: profile.unknown,
            next_actions: if status == "refuted" { Vec::new() } else { profile.next.to_vec() },
            occurrences: 1,
            other_finding_ids: Vec::new(),
        });
    }
    let mut by_actionability = BTreeMap::new();
    for finding in grouped.values() {
        let name = match finding.actionability {
            Actionability::ExploitLead => "exploit_lead",
            Actionability::Exposure => "exposure",
            Actionability::Hardening => "hardening",
        };
        *by_actionability.entry(name).or_insert(0) += 1;
    }
    let all: Vec<AgentFinding> = grouped.into_values()
        .filter(|finding| filter.is_none_or(|wanted| finding.actionability == wanted))
        .collect();
    AgentFindingsPage {
        total: all.len(),
        offset,
        by_actionability,
        findings: all.into_iter().skip(offset).take(limit).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spidertron_core::attribution::ActorKind;
    use std::collections::HashMap;

    fn finding(id: &str, rule: &str, severity: &str, exchange: &str, description: &str, at: i64) -> FindingRecord {
        FindingRecord {
            id: id.into(), project_id: "p".into(), exchange_id: Some(exchange.into()), rule_id: rule.into(),
            title: rule.into(), severity: severity.into(), category: "c".into(), confidence: "medium".into(),
            description: description.into(), evidence: "e".into(), remediation: String::new(), status: "open".into(),
            actor_name: "scanner".into(), actor_kind: ActorKind::Engine, task_id: None, created_at_ms: at,
        }
    }

    fn fixtures() -> (Vec<FindingRecord>, HashMap<String, (String, String)>) {
        let findings = vec![
            finding("h1", "passive.missing_csp", "low", "e1", "", 1),
            finding("h2", "passive.missing_csp", "low", "e2", "", 2),
            finding("h3", "passive.cleartext_http", "low", "e1", "", 3),
            finding("x1", "passive.directory_listing", "medium", "e3", "", 4),
            finding("s1", "active.sql_error_anomaly", "high", "e4", "A probe on parameter `q` produced a signal", 5),
            finding("s2", "active.boolean_sqli_string", "high", "e5", "A probe on parameter `q` produced a signal", 6),
            finding("s3", "active.sql_error_anomaly", "high", "e6", "A probe on parameter `email` produced a signal", 7),
            finding("r1", "active.reflected_html_marker", "medium", "e4", "A probe on parameter `q` produced a signal", 8),
        ];
        let targets = [("e1", "GET", "/"), ("e2", "GET", "/about"), ("e3", "GET", "/files"), ("e4", "GET", "/search"),
                       ("e5", "GET", "/search"), ("e6", "POST", "/login")]
            .into_iter().map(|(id, m, p)| (id.to_string(), (m.to_string(), p.to_string()))).collect();
        (findings, targets)
    }

    #[test]
    fn exploit_leads_come_first_and_hardening_is_folded_and_marked() {
        let (findings, targets) = fixtures();
        let page = agent_findings(&findings, &targets, None, 0, 50);
        let view: Vec<_> = page.findings.iter().map(|f| (f.finding_id.as_str(), f.kind, f.actionability, f.occurrences)).collect();
        assert_eq!(view, [
            ("s1", "sql_injection", Actionability::ExploitLead, 2),
            ("s3", "sql_injection", Actionability::ExploitLead, 1),
            ("r1", "reflected_input", Actionability::ExploitLead, 1),
            ("x1", "directory_listing", Actionability::Exposure, 1),
            ("h3", "cleartext_transport", Actionability::Hardening, 1),
            ("h1", "missing_protection", Actionability::Hardening, 2),
        ]);
        assert_eq!(page.by_actionability, BTreeMap::from([("exploit_lead", 3), ("exposure", 1), ("hardening", 2)]));
        let lead = &page.findings[0];
        assert_eq!(lead.target, AgentTarget { method: Some("GET".into()), path: Some("/search".into()), parameter: Some("q".into()) });
        assert_eq!((lead.status, lead.other_finding_ids.as_slice()), ("tested", ["s2".to_string()].as_slice()));
        assert!(!lead.next_actions.is_empty() && !lead.unknown.is_empty());
        let hardening = page.findings.last().unwrap();
        assert_eq!((hardening.status, hardening.next_actions.len()), ("suspected", 0));
        assert!(hardening.unknown.contains("Nothing that sending requests"));
    }

    #[test]
    fn paging_filtering_and_order_are_stable() {
        let (mut findings, targets) = fixtures();
        let first = agent_findings(&findings, &targets, None, 0, 2);
        let second = agent_findings(&findings, &targets, None, 2, 2);
        assert_eq!((first.total, first.findings.len(), second.findings[0].finding_id.as_str()), (6, 2, "r1"));
        findings.reverse();
        let again = agent_findings(&findings, &targets, None, 0, 2);
        assert_eq!(again.findings.iter().map(|f| &f.finding_id).collect::<Vec<_>>(),
                   first.findings.iter().map(|f| &f.finding_id).collect::<Vec<_>>());
        let leads = agent_findings(&findings, &targets, Some(Actionability::ExploitLead), 0, 50);
        assert_eq!((leads.total, leads.by_actionability.len()), (3, 3));
    }

    #[test]
    fn lifecycle_follows_recorded_status_and_never_confirms_on_its_own() {
        let (mut findings, targets) = fixtures();
        assert!(agent_findings(&findings, &targets, None, 0, 50).findings.iter().all(|f| f.status != "confirmed"));
        findings[4].status = "confirmed".into();
        findings[6].status = "false_positive".into();
        let page = agent_findings(&findings, &targets, None, 0, 50);
        let by_id = |id: &str| page.findings.iter().find(|f| f.finding_id == id).unwrap();
        assert_eq!((by_id("s1").status, by_id("s1").confidence), ("confirmed", 0.95));
        assert_eq!((by_id("s3").status, by_id("s3").confidence, by_id("s3").next_actions.len()), ("refuted", 0.0, 0));
        let unknown = finding("u1", "custom.rule", "info", "missing", "", 9);
        let page = agent_findings(&[unknown], &targets, None, 0, 5);
        assert_eq!((page.findings[0].kind, page.findings[0].target.path.clone()), ("other", None));
    }
}
