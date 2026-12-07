use crate::events::NodeEvent;
use crate::oast::OastManager;
use crate::pools::RequestRateGate;
use crate::replay::{send_raw_request, ReplayRequestParams};
use crate::scanner_registry::{ActiveCheckCoverage, CheckCoverageStatus, ACTIVE_CHECK_REGISTRY_VERSION};
use crate::scanner_json::{json_number_fields, json_string_fields, mutate_json_string};
use regex::Regex;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, ActorKind, TrafficSource};
use spidertron_core::http::{decoded_body_view, decoded_body_view_bounded, find_header_end, header_value, parse_raw_request, parse_raw_response};
use spidertron_core::reporting::{IncompleteBodyReasons, PassiveBodyCoverage};
use spidertron_core::scope::is_in_scope;
use spidertron_store::{ExchangeDetail, FindingRecord, ProjectStore};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::broadcast;

const MAX_BASIC_INSERTION_POINTS: usize = 6;
pub(crate) const BASIC_ACTIVE_PER_ITEM_BUDGET: usize = MAX_BASIC_INSERTION_POINTS * 3;

#[derive(Debug, Clone)]
pub struct CandidateFinding {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub severity: &'static str,
    pub category: &'static str,
    pub confidence: &'static str,
    pub description: String,
    pub evidence: String,
    pub remediation: &'static str,
}

/// Extensible passive analyzer trait for adding custom checks over recorded traffic.
pub trait PassiveCheck: Send + Sync {
    fn id(&self) -> &'static str;
    fn inspect(&self, ex: &ExchangeDetail, decoded_body: &str, decoded_bytes: &[u8]) -> Vec<CandidateFinding>;
    fn inspect_with_coverage(&self, ex: &ExchangeDetail, decoded_body: &str, decoded_bytes: &[u8],
        _coverage: Option<&mut PassiveResponseCoverage>) -> Vec<CandidateFinding> {
        self.inspect(ex, decoded_body, decoded_bytes)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PassiveCheckCoverage {
    pub check_id: String,
    pub responses_inspected: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bodies_incomplete: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete_body_reasons: Option<IncompleteBodyReasons>,
    pub findings_created: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub finding_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signals_detected: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings_suppressed: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_errors: Option<u32>,
    #[serde(default)]
    pub recent_responses: Vec<PassiveResponseCoverage>,
    #[serde(default)]
    pub responses_omitted: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_check_totals: Option<BTreeMap<String, HeaderCheckTotals>>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeaderCheckTotals {
    pub signal: u32,
    pub no_signal: u32,
    pub not_applicable: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PassiveResponseCoverage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_inspection: Option<BodyInspection>,
    pub exchange_id: String,
    pub signals_detected: u32,
    pub findings_created: u32,
    pub findings_suppressed: u32,
    pub storage_errors: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_header_checks: Option<PageHeaderChecks>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_only_csp_present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced_csp_checks: Option<EnforcedCspChecks>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnforcedCspChecks {
    pub empty_csp: Option<bool>,
    pub csp_allows_unsafe_inline_script: Option<bool>,
}

/// Each applicable predicate records whether it found a missing or ineffective header.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PageHeaderChecks {
    pub missing_csp: Option<bool>,
    pub missing_clickjacking_protection: Option<bool>,
    pub missing_x_content_type_options: Option<bool>,
}

const MAX_PASSIVE_RESPONSE_SAMPLES: usize = 128;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BodyInspection { Complete, Empty, PrefixOnly, DecodeFailed, UnsupportedEncoding }

impl BodyInspection {
    /// Return whether the body was incomplete, recording its reason when measured.
    fn record_incomplete(self, reasons: Option<&mut IncompleteBodyReasons>) -> bool {
        let counter = match self {
            Self::PrefixOnly => reasons.map(|r| &mut r.prefix_only),
            Self::DecodeFailed => reasons.map(|r| &mut r.decode_failed),
            Self::UnsupportedEncoding => reasons.map(|r| &mut r.unsupported_encoding),
            Self::Complete | Self::Empty => return false,
        };
        if let Some(n) = counter {
            *n = n.saturating_add(1);
        }
        true
    }
}

impl PassiveCheckCoverage {
    fn new(check_id: &str) -> Self {
        Self {
            check_id: check_id.into(), signals_detected: Some(0),
            findings_suppressed: Some(0), storage_errors: Some(0), bodies_incomplete: Some(0),
            incomplete_body_reasons: Some(IncompleteBodyReasons::default()),
            header_check_totals: (check_id == "passive.security_headers").then(BTreeMap::new),
            ..Self::default()
        }
    }

    pub fn report_body_coverage(&self) -> Option<PassiveBodyCoverage> {
        let incomplete = self.bodies_incomplete?;
        // Older records kept the total but recorded reasons only in their recent samples.
        let reasons = self.incomplete_body_reasons.unwrap_or_else(|| {
            let mut counts = IncompleteBodyReasons::default();
            for sample in &self.recent_responses {
                if let Some(outcome) = sample.body_inspection {
                    outcome.record_incomplete(Some(&mut counts));
                }
            }
            counts
        });
        Some(PassiveBodyCoverage {
            check_id: self.check_id.clone(),
            responses_inspected: self.responses_inspected,
            bodies_incomplete: incomplete,
            reason_unavailable: incomplete.saturating_sub(reasons.prefix_only)
                .saturating_sub(reasons.decode_failed).saturating_sub(reasons.unsupported_encoding),
            reasons,
        })
    }

    fn record_response(&mut self, sample: PassiveResponseCoverage) {
        self.responses_inspected = self.responses_inspected.saturating_add(1);
        if sample.body_inspection.is_some_and(|outcome| {
            outcome.record_incomplete(self.incomplete_body_reasons.as_mut())
        }) {
            self.bodies_incomplete = self.bodies_incomplete.map(|n| n.saturating_add(1));
        }
        self.signals_detected = self.signals_detected.map(|count| count.saturating_add(sample.signals_detected));
        self.findings_created = self.findings_created.saturating_add(sample.findings_created);
        self.findings_suppressed = self.findings_suppressed.map(|count| count.saturating_add(sample.findings_suppressed));
        self.storage_errors = self.storage_errors.map(|count| count.saturating_add(sample.storage_errors));
        if let (Some(totals), Some(page), Some(csp)) =
            (&mut self.header_check_totals, &sample.page_header_checks, &sample.enforced_csp_checks)
        {
            for (rule, outcome) in [
                ("missing_csp", page.missing_csp),
                ("missing_clickjacking_protection", page.missing_clickjacking_protection),
                ("missing_x_content_type_options", page.missing_x_content_type_options),
                ("empty_csp", csp.empty_csp),
                ("csp_allows_unsafe_inline_script", csp.csp_allows_unsafe_inline_script),
            ] {
                let counts = totals.entry(rule.to_owned()).or_default();
                match outcome {
                    Some(true) => counts.signal += 1,
                    Some(false) => counts.no_signal += 1,
                    None => counts.not_applicable += 1,
                }
            }
        }
        if self.recent_responses.len() == MAX_PASSIVE_RESPONSE_SAMPLES {
            self.recent_responses.remove(0);
            self.responses_omitted = self.responses_omitted.saturating_add(1);
        }
        self.recent_responses.push(sample);
    }
}

fn cookie_has_flag(set_cookie: &str, flag: &str) -> bool {
    set_cookie.split(';').skip(1).any(|attribute| {
        let name = attribute.split_once('=').map(|(name, _)| name).unwrap_or(attribute).trim();
        name.eq_ignore_ascii_case(flag)
    })
}

fn cookie_attribute_value<'a>(set_cookie: &'a str, name: &str) -> Option<&'a str> {
    set_cookie.split(';').skip(1).filter_map(|attribute| {
        let (attribute_name, value) = attribute.trim().split_once('=')?;
        attribute_name.trim().eq_ignore_ascii_case(name).then_some(value.trim())
    }).last()
}

fn cookie_has_nonempty_attribute(set_cookie: &str, name: &str) -> bool {
    set_cookie.split(';').skip(1).any(|attribute| {
        attribute.trim().split_once('=').is_some_and(|(attribute_name, value)|
            attribute_name.trim().eq_ignore_ascii_case(name) && !value.trim().is_empty())
    })
}

fn rejected_cookie_attributes(set_cookie: &str) -> Vec<&'static str> {
    let Some((name, _)) = set_cookie.split(';').next().and_then(|pair| pair.split_once('=')) else {
        return Vec::new();
    };
    let name = name.trim();
    let has_prefix = |prefix: &str| name.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix));
    let secure = cookie_has_flag(set_cookie, "Secure");
    let mut reasons = Vec::new();
    if cookie_has_flag(set_cookie, "Partitioned") && !secure {
        reasons.push("Partitioned without Secure");
    }
    if cookie_attribute_value(set_cookie, "SameSite")
        .is_some_and(|value| value.eq_ignore_ascii_case("None")) && !secure {
        reasons.push("SameSite=None without Secure");
    }
    if has_prefix("__Secure-") && !secure {
        reasons.push("__Secure- prefix without Secure");
    }
    if has_prefix("__Http-") {
        if !secure { reasons.push("__Http- prefix without Secure"); }
        if !cookie_has_flag(set_cookie, "HttpOnly") { reasons.push("__Http- prefix without HttpOnly"); }
    }
    if has_prefix("__Host-") {
        if has_prefix("__Host-Http-") && !cookie_has_flag(set_cookie, "HttpOnly") {
            reasons.push("__Host-Http- prefix without HttpOnly");
        }
        if !secure { reasons.push("__Host- prefix without Secure"); }
        if cookie_attribute_value(set_cookie, "Path") != Some("/") {
            reasons.push("__Host- prefix without Path=/");
        }
        if cookie_has_nonempty_attribute(set_cookie, "Domain") {
            reasons.push("__Host- prefix with Domain");
        }
    }
    reasons
}

fn authenticated_shared_cache_directive(values: &[&str]) -> Option<&'static str> {
    let mut public = false;
    let mut shared_age = false;
    let mut blocked = false;
    for value in values {
        for directive in split_http_list(value).take(64) {
            let directive = directive.trim();
            if directive.eq_ignore_ascii_case("no-store") || directive.eq_ignore_ascii_case("private") {
                blocked = true;
            } else if directive.eq_ignore_ascii_case("public") {
                public = true;
            } else if let Some((name, age)) = directive.split_once('=') {
                if name.trim().eq_ignore_ascii_case("s-maxage") {
                    let age = age.trim();
                    let age = age.strip_prefix('"').and_then(|part| part.strip_suffix('"')).unwrap_or(age);
                    shared_age |= age.bytes().all(|byte| byte.is_ascii_digit())
                        && !age.is_empty() && age.parse::<u64>().is_ok_and(|seconds| seconds > 0);
                }
            }
        }
    }
    if blocked { None } else if public { Some("public") }
    else if shared_age { Some("s-maxage") } else { None }
}

fn split_http_list(value: &str) -> impl Iterator<Item = &str> {
    let mut quoted = false;
    let mut escaped = false;
    value.split(move |ch| {
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if !quoted && ch == ',' {
            return true;
        }
        false
    })
}

fn hsts_max_age(value: &str) -> Option<u64> {
    let mut max_age = None;
    for directive in value.split(';') {
        let Some((name, raw)) = directive.split_once('=') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("max-age") {
            continue;
        }
        if max_age.is_some() {
            return None;
        }
        let raw = raw.trim();
        let digits = raw
            .strip_prefix('"')
            .and_then(|part| part.strip_suffix('"'))
            .unwrap_or(raw);
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        max_age = Some(digits.parse().ok()?);
    }
    max_age
}

fn effective_nosniff(value: &str) -> bool {
    value.split(',').next()
        .is_some_and(|first| first.trim().eq_ignore_ascii_case("nosniff"))
}

fn unsafe_referrer_policy(values: &[&str]) -> bool {
    let mut unsafe_url = false;
    for token in values.iter().flat_map(|value| value.split(',')) {
        let token = token.trim();
        if ["no-referrer", "no-referrer-when-downgrade", "same-origin", "origin",
            "strict-origin", "origin-when-cross-origin", "strict-origin-when-cross-origin",
            "unsafe-url"].iter().any(|policy| token.eq_ignore_ascii_case(policy)) {
            unsafe_url = token.eq_ignore_ascii_case("unsafe-url");
        }
    }
    unsafe_url
}

fn x_frame_options_block_cross_origin(value: &str) -> bool {
    let mut allow_all = false;
    let mut other = false;
    for token in split_http_list(value) {
        let token = token.trim_matches([' ', '\t']);
        if token.eq_ignore_ascii_case("deny") || token.eq_ignore_ascii_case("sameorigin") {
            return true;
        }
        if token.eq_ignore_ascii_case("allowall") {
            allow_all = true;
        } else {
            other = true;
        }
    }
    // A lone legacy ALLOWALL permits framing. A conflict involving it blocks.
    allow_all && other
}

// Each policy is enforced independently. Only the first occurrence of a
// directive in a policy applies. None leaves the decision to X-Frame-Options.
fn frame_ancestors_allow_wildcard(policies: &[&str]) -> Option<bool> {
    let mut wildcard = None;
    for policy in policies.iter().flat_map(|value| value.split(',')) {
        for directive in policy.split(';') {
            let mut tokens = directive.split_ascii_whitespace();
            if tokens.next().is_some_and(|name| name.eq_ignore_ascii_case("frame-ancestors")) {
                if !tokens.any(|source| source == "*") {
                    return Some(false);
                }
                wildcard = Some(true);
                break;
            }
        }
    }
    wildcard
}

fn csp_has_only_empty_enforced_values(policies: &[&str]) -> bool {
    !policies.is_empty() && policies.iter().all(|policy| policy.bytes()
        .all(|byte| byte.is_ascii_whitespace() || matches!(byte, b';' | b',')))
}

fn csp_allows_arbitrary_inline_scripts(policies: &[&str]) -> bool {
    let mut explicitly_allowed = false;
    for policy in policies.iter().flat_map(|value| value.split(',')) {
        let mut script_elem = None;
        let mut script = None;
        let mut default = None;
        let mut sandbox_seen = false;
        for directive in policy.split(';').filter(|d| d.is_ascii()) {
            let mut parts = directive.split_ascii_whitespace();
            let Some(name) = parts.next() else { continue; };
            if name.eq_ignore_ascii_case("script-src-elem") && script_elem.is_none() {
                script_elem = Some(parts);
            } else if name.eq_ignore_ascii_case("script-src") && script.is_none() {
                script = Some(parts);
            } else if name.eq_ignore_ascii_case("default-src") && default.is_none() {
                default = Some(parts);
            } else if name.eq_ignore_ascii_case("sandbox") && !sandbox_seen {
                sandbox_seen = true;
                if !parts.any(|token| token.eq_ignore_ascii_case("allow-scripts")) {
                    return false;
                }
            }
        }
        // A policy with no applicable source directive adds no script restriction.
        let Some(sources) = script_elem.or(script).or(default) else { continue; };
        let mut unsafe_inline = false;
        for source in sources {
            let lower = source.to_ascii_lowercase();
            if lower == "'strict-dynamic'" || lower.starts_with("'nonce-")
                || lower.starts_with("'sha256-") || lower.starts_with("'sha384-")
                || lower.starts_with("'sha512-") {
                return false;
            }
            unsafe_inline |= lower == "'unsafe-inline'";
        }
        if !unsafe_inline {
            return false;
        }
        explicitly_allowed = true;
    }
    explicitly_allowed
}

/// Inspect the static document with the same scripting-enabled parse mode as the browser.
fn has_html_password_input(html: &str) -> bool {
    use html5ever::tendril::TendrilSink;
    static INPUT: OnceLock<Regex> = OnceLock::new();
    if !INPUT.get_or_init(|| Regex::new(r"(?i-u)<input[\t\n\x0C\r />]").expect("input start tag")).is_match(html) {
        return false;
    }
    let document = html5ever::parse_document(dom_query::Document::default(), Default::default()).one(html);
    let contains_password = document.root().descendants_it().any(|node| {
        node.qual_name_ref().is_some_and(|name|
            name.ns == html5ever::ns!(html) && name.local == html5ever::local_name!("input"))
            && node.attr("type").is_some_and(|value| value.eq_ignore_ascii_case("password"))
    });
    contains_password
}

fn mixed_content_tag(html: &str) -> Option<&'static str> {
    static TAG_RE: OnceLock<Regex> = OnceLock::new();
    static ATTR_RE: OnceLock<Regex> = OnceLock::new();
    let tags = TAG_RE.get_or_init(|| Regex::new(r"(?is)<(script|iframe|form|link)(?P<attrs>\s[^>]*)?>")
        .expect("mixed-content tag regex"));
    let attrs = ATTR_RE.get_or_init(|| Regex::new(
        r#"(?is)(?:^|\s)([a-z][a-z0-9:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>=`]+))"#
    ).expect("mixed-content attribute regex"));
    // Commented-out examples are not live resources. An unterminated comment
    // hides the remainder of this bounded passive response view.
    let mut visible = String::with_capacity(html.len());
    let mut rest = html;
    loop {
        let Some(start) = rest.find("<!--") else { visible.push_str(rest); break; };
        visible.push_str(&rest[..start]);
        let Some(end) = rest[start + 4..].find("-->") else { break; };
        rest = &rest[start + 4 + end + 3..];
    }
    for tag in tags.captures_iter(&visible) {
        let name = tag.get(1)?.as_str();
        let wanted = if name.eq_ignore_ascii_case("form") { "action" }
            else if name.eq_ignore_ascii_case("link") { "href" } else { "src" };
        let mut target = None;
        let mut rel = None;
        let mut ambiguous = false;
        for attr in attrs.captures_iter(tag.name("attrs").map(|part| part.as_str()).unwrap_or("")) {
            let key = attr.get(1).unwrap().as_str();
            let value = attr.get(2).or_else(|| attr.get(3)).or_else(|| attr.get(4))
                .map(|part| part.as_str()).unwrap_or("");
            if key.eq_ignore_ascii_case(wanted) {
                ambiguous |= target.replace(value).is_some();
            } else if name.eq_ignore_ascii_case("link") && key.eq_ignore_ascii_case("rel") {
                ambiguous |= rel.replace(value).is_some();
            }
        }
        if ambiguous || name.eq_ignore_ascii_case("link") && !rel.is_some_and(|value: &str|
            value.split_ascii_whitespace().any(|token| token.eq_ignore_ascii_case("stylesheet"))) {
            continue;
        }
        if target.is_some_and(|value: &str| value.len() > 7
            && value.get(..7).is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))) {
            return Some(if name.eq_ignore_ascii_case("script") { "script src" }
                else if name.eq_ignore_ascii_case("iframe") { "iframe src" }
                else if name.eq_ignore_ascii_case("form") { "form action" }
                else { "stylesheet href" });
        }
    }
    None
}

fn directory_listing_signature(body: &str, request_path: &str) -> bool {
    if body.len() > 256 * 1024 { return false; }
    let heading = |tag: &str| -> Option<String> {
        let pattern = format!(r"(?is)<{tag}\b[^>]*>\s*index of\s+([^<]+)</{tag}\s*>");
        let capture = Regex::new(&pattern).ok()?.captures(body)?;
        let path = capture.get(1)?.as_str().trim();
        (path.starts_with('/') && path.len() <= 2048).then(|| path.to_string())
    };
    let Some(title_path) = heading("title") else { return false; };
    if heading("h1").as_deref() != Some(title_path.as_str()) { return false; }
    if title_path.trim_end_matches('/') != request_path.trim_end_matches('/') { return false; }
    let listing = Regex::new(r"(?is)<pre\b[^>]*>(.*?)</pre\s*>|<table\b[^>]*>(.*?)</table\s*>")
        .expect("listing container regex");
    let link = Regex::new(r#"(?is)<a\b[^>]*\bhref\s*=\s*(?:"([^"]+)"|'([^']+)')"#)
        .expect("listing link regex");
    let found = listing.captures_iter(body).any(|container| {
        let Some(content) = container.get(1).or_else(|| container.get(2)) else { return false; };
        link.captures_iter(content.as_str()).any(|anchor| {
            let href = anchor.get(1).or_else(|| anchor.get(2)).map(|value| value.as_str()).unwrap_or("");
            !href.is_empty() && !href.starts_with(['/', '?', '#']) && href != "../"
                && !href.contains(':') && !href.contains('\\')
        })
    });
    found
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PassiveResponseMedia {
    Html,
    Json,
    JavaScript,
    Other,
}

fn passive_response_media(content_type: &str) -> PassiveResponseMedia {
    let essence = content_type.split(';').next().unwrap_or("").trim();
    let Ok(media) = essence.parse::<mime::Mime>() else { return PassiveResponseMedia::Other; };
    match media.essence_str() {
        "text/html" => PassiveResponseMedia::Html,
        "application/json" | "text/json" => PassiveResponseMedia::Json,
        _ if media.suffix() == Some(mime::JSON) => PassiveResponseMedia::Json,
        "application/ecmascript" | "application/javascript" | "application/x-ecmascript" |
        "application/x-javascript" | "text/ecmascript" | "text/javascript" |
        "text/javascript1.0" | "text/javascript1.1" | "text/javascript1.2" |
        "text/javascript1.3" | "text/javascript1.4" | "text/javascript1.5" |
        "text/jscript" | "text/livescript" | "text/x-ecmascript" | "text/x-javascript" => PassiveResponseMedia::JavaScript,
        _ => PassiveResponseMedia::Other,
    }
}

struct BuiltinSecurityHeadersCheck;
impl PassiveCheck for BuiltinSecurityHeadersCheck {
    fn id(&self) -> &'static str { "passive.security_headers" }
    fn inspect(&self, ex: &ExchangeDetail, decoded_body: &str, decoded_bytes: &[u8]) -> Vec<CandidateFinding> {
        self.inspect_with_coverage(ex, decoded_body, decoded_bytes, None)
    }

    fn inspect_with_coverage(&self, ex: &ExchangeDetail, decoded_body: &str, decoded_bytes: &[u8],
        coverage: Option<&mut PassiveResponseCoverage>) -> Vec<CandidateFinding> {
        let mut out = Vec::new();
        let media = passive_response_media(&ex.summary.content_type);
        let is_html = media == PassiveResponseMedia::Html;
        let html = is_html.then(|| {
            let charset = spidertron_core::inspector::declared_charset(&ex.summary.content_type);
            spidertron_core::inspector::decode_html_text(decoded_bytes, charset.as_deref()).0
        });
        let decoded_body = html.as_deref().unwrap_or(decoded_body);
        let status = ex.summary.status_code.unwrap_or(0);

        let missing_csp = is_html.then(|| header_value(&ex.resp_headers, "content-security-policy").is_none());
        let report_only = is_html.then(|| header_value(&ex.resp_headers, "content-security-policy-report-only").is_some());
        let policies: Vec<_> = if is_html {
            ex.resp_headers.iter()
                .filter(|header| header.name.eq_ignore_ascii_case("content-security-policy"))
                .map(|header| header.value.as_str()).collect()
        } else {
            Vec::new()
        };
        let applicable = !policies.is_empty() && (200..300).contains(&status);
        let csp_checks = EnforcedCspChecks {
            empty_csp: applicable.then(|| csp_has_only_empty_enforced_values(&policies)),
            csp_allows_unsafe_inline_script: applicable.then(|| csp_allows_arbitrary_inline_scripts(&policies)),
        };
        let mut checks = coverage.map(|sample| {
            sample.report_only_csp_present = report_only;
            sample.enforced_csp_checks = Some(csp_checks);
            sample.page_header_checks.insert(PageHeaderChecks { missing_csp, ..Default::default() })
        });
        if missing_csp == Some(true) {
            let (title, evidence, remediation) = if report_only == Some(true) {
                ("Report-only CSP header without an enforced CSP header",
                 "The response included Content-Security-Policy-Report-Only and omitted Content-Security-Policy.".to_owned(),
                 "Deploy the tested directives in a Content-Security-Policy response header.")
            } else {
                ("Missing Content-Security-Policy header",
                 format!("{} {} returned text/html without CSP", ex.summary.method, ex.summary.path),
                 "Set a strict Content-Security-Policy header on HTML responses.")
            };
            out.push(CandidateFinding {
                rule_id: "passive.missing_csp",
                title,
                severity: "low",
                category: "headers",
                confidence: "high",
                description: "The HTML response has no enforced CSP header.".into(),
                evidence,
                remediation,
            });
        }

        if csp_checks.empty_csp == Some(true) {
            out.push(CandidateFinding {
                rule_id: "passive.empty_csp",
                title: "Enforced Content-Security-Policy header has no directives",
                severity: "low",
                category: "headers",
                confidence: "high",
                description: "Every enforced CSP header on this HTML response is empty or contains only policy separators.".into(),
                evidence: format!("{} {} returned enforced CSP headers without directives", ex.summary.method, ex.summary.path),
                remediation: "Configure an enforced CSP header with the directives required by this page.",
            });
        }
        if csp_checks.csp_allows_unsafe_inline_script == Some(true) {
            out.push(CandidateFinding {
                rule_id: "passive.csp_allows_unsafe_inline_script",
                title: "CSP permits arbitrary inline scripts",
                severity: "low",
                category: "headers",
                confidence: "high",
                description: "An enforced response header explicitly allows arbitrary inline script elements. The other inspected CSP header directives allow them as well.".into(),
                evidence: format!("{} {} returned an enforced CSP allowing arbitrary inline scripts; policy values omitted", ex.summary.method, ex.summary.path),
                remediation: "Remove 'unsafe-inline' from script sources and use nonces or hashes for intended inline scripts.",
            });
        }

        if ex.summary.scheme == "https" && is_html && (200..300).contains(&status) {
            let policies: Vec<_> = ex.resp_headers.iter()
                .filter(|header| header.name.eq_ignore_ascii_case("referrer-policy"))
                .map(|header| header.value.as_str()).collect();
            if unsafe_referrer_policy(&policies) {
                out.push(CandidateFinding {
                    rule_id: "passive.unsafe_referrer_policy",
                    title: "Referrer-Policy permits full URL disclosure",
                    severity: "low",
                    category: "headers",
                    confidence: "high",
                    description: "The effective unsafe-url policy sends the document URL as a referrer to other origins, including HTTP destinations. The scanner has not observed a sensitive URL or outgoing Referer header.".into(),
                    evidence: format!("{} {} returned effective Referrer-Policy: unsafe-url",
                        ex.summary.method, ex.summary.path),
                    remediation: "Use strict-origin-when-cross-origin, same-origin, or a more restrictive policy for HTML documents.",
                });
            }
        }

        if is_html {
            let wildcard = frame_ancestors_allow_wildcard(&policies);
            let missing_protection = wildcard.unwrap_or_else(|| {
                let values: Vec<_> = ex.resp_headers.iter()
                    .filter(|header| header.name.eq_ignore_ascii_case("x-frame-options"))
                    .map(|header| header.value.as_str()).collect();
                !x_frame_options_block_cross_origin(&values.join(", "))
            });
            if let Some(checks) = checks.as_deref_mut() {
                checks.missing_clickjacking_protection = Some(missing_protection);
            }
            if missing_protection {
                out.push(CandidateFinding {
                    rule_id: "passive.missing_clickjacking_protection",
                    title: "Missing or ineffective clickjacking protection (X-Frame-Options / frame-ancestors)",
                    severity: "low",
                    category: "headers",
                    confidence: "high",
                    description: if wildcard == Some(true) {
                        "Every enforced frame-ancestors directive that applies allows the wildcard source. Browsers use these directives even when X-Frame-Options is present."
                    } else {
                        "The HTML response has no enforced frame-ancestors directive and lacks a recognized X-Frame-Options policy."
                    }.into(),
                    evidence: format!("{} {} can potentially be framed cross-origin", ex.summary.method, ex.summary.path),
                    remediation: "Set the enforced frame-ancestors directive to 'none', 'self', or the origins allowed to embed this page.",
                });
            }
        }

        if media != PassiveResponseMedia::Other {
            let nosniff = header_value(&ex.resp_headers, "x-content-type-options")
                .map(effective_nosniff)
                .unwrap_or(false);
            if let Some(checks) = checks {
                checks.missing_x_content_type_options = Some(!nosniff);
            }
            if !nosniff {
                out.push(CandidateFinding {
                    rule_id: "passive.missing_x_content_type_options",
                    title: "Missing or ineffective X-Content-Type-Options: nosniff header",
                    severity: "info",
                    category: "headers",
                    confidence: "high",
                    description: "Response does not provide an effective X-Content-Type-Options: nosniff value.".into(),
                    evidence: format!("{} {} ({})", ex.summary.method, ex.summary.path, ex.summary.content_type),
                    remediation: "Send X-Content-Type-Options: nosniff on HTTP responses.",
                });
            }
        }

        if ex.summary.scheme == "https"
            && header_value(&ex.resp_headers, "strict-transport-security").is_none()
        {
            out.push(CandidateFinding {
                rule_id: "passive.missing_hsts",
                title: "Missing Strict-Transport-Security header",
                severity: "low",
                category: "transport",
                confidence: "high",
                description: "HTTPS response omits Strict-Transport-Security (HSTS).".into(),
                evidence: format!("https://{}:{}{}", ex.summary.host, ex.summary.port, ex.summary.path),
                remediation: "Include Strict-Transport-Security with an appropriate max-age directive.",
            });
        }

        if ex.summary.scheme == "https" {
            let hsts_headers: Vec<_> = ex
                .resp_headers
                .iter()
                .filter(|header| header.name.eq_ignore_ascii_case("strict-transport-security"))
                .collect();
            if hsts_headers.first().is_some_and(|header| hsts_max_age(&header.value) == Some(0)) {
                out.push(CandidateFinding {
                    rule_id: "passive.disabled_hsts",
                    title: "HSTS policy disabled by max-age=0",
                    severity: "low",
                    category: "transport",
                    confidence: "high",
                    description: "HTTPS response sets Strict-Transport-Security: max-age=0, which removes the host's HSTS policy.".into(),
                    evidence: format!("https://{}:{}{} returned HSTS max-age=0", ex.summary.host, ex.summary.port, ex.summary.path),
                    remediation: "Set a positive HSTS max-age after confirming the host and intended subdomains serve HTTPS.",
                });
            }
            if hsts_headers.first().is_some_and(|header| hsts_max_age(&header.value).is_none()) {
                out.push(CandidateFinding {
                    rule_id: "passive.invalid_hsts",
                    title: "Ineffective Strict-Transport-Security policy",
                    severity: "low",
                    category: "transport",
                    confidence: "high",
                    description: "The first HTTPS Strict-Transport-Security header lacks one valid max-age directive; browsers ignore invalid HSTS policy fields.".into(),
                    evidence: format!("https://{}:{}{} returned an invalid first HSTS field", ex.summary.host, ex.summary.port, ex.summary.path),
                    remediation: "Send one Strict-Transport-Security header with one nonnegative decimal max-age directive.",
                });
            }
        }

        if ex.summary.scheme == "http" && is_html && (200..300).contains(&status) {
            out.push(CandidateFinding {
                rule_id: "passive.cleartext_http",
                title: "HTML page served over unencrypted HTTP",
                severity: "low",
                category: "transport",
                confidence: "high",
                description: "Target served an HTML response over plaintext HTTP instead of redirecting to HTTPS.".into(),
                evidence: format!("http://{}:{}{} returned HTTP {}", ex.summary.host, ex.summary.port, ex.summary.path, status),
                remediation: "Redirect HTTP traffic to HTTPS and enable HSTS.",
            });

            if has_html_password_input(decoded_body) {
                out.push(CandidateFinding {
                    rule_id: "passive.cleartext_password_form",
                    title: "Password input in an unencrypted HTTP page",
                    severity: "high",
                    category: "transport",
                    confidence: "high",
                    description: "The HTML document served over plaintext HTTP contains a password input field.".into(),
                    evidence: "The saved HTTP response contains an HTML input whose type is password.".into(),
                    remediation: "Serve authentication pages and form submissions exclusively over HTTPS.",
                });
            }
        }

        if ex.summary.scheme == "https" && is_html {
            if let Some(kind) = mixed_content_tag(decoded_body) {
                out.push(CandidateFinding {
                    rule_id: "passive.mixed_content",
                    title: "Active mixed content referenced on HTTPS page",
                    severity: "medium",
                    category: "transport",
                    confidence: "high",
                    description: format!("HTTPS HTML document references an unencrypted http:// {kind}."),
                    evidence: format!("HTTPS HTML contains <{kind}> with an http:// URL; the URL is omitted (see linked exchange)"),
                    remediation: "Serve all subresources and form targets over HTTPS.",
                });
            }
        }

        // Check software version banners in Server / X-Powered-By headers
        for hdr_name in ["server", "x-powered-by"] {
            if let Some(val) = header_value(&ex.resp_headers, hdr_name) {
                let v = val.trim();
                let has_version = v.contains('/') && v.chars().any(|c| c.is_ascii_digit());
                if has_version || hdr_name == "x-powered-by" && !v.is_empty() {
                    out.push(CandidateFinding {
                        rule_id: "passive.server_version_disclosure",
                        title: "Server or technology version disclosed in HTTP headers",
                        severity: "info",
                        category: "disclosure",
                        confidence: "high",
                        description: "Response header reveals web server or backend framework version information.".into(),
                        evidence: format!("{hdr_name}: {v}"),
                        remediation: "Suppress or minimize detailed version tokens in Server and X-Powered-By headers.",
                    });
                    break;
                }
            }
        }

        // Check overly permissive CORS
        let acao = header_value(&ex.resp_headers, "access-control-allow-origin").unwrap_or("");
        let acac = header_value(&ex.resp_headers, "access-control-allow-credentials").unwrap_or("");
        if acao.trim() == "*" && acac.eq_ignore_ascii_case("true") {
            out.push(CandidateFinding {
                rule_id: "passive.cors_wildcard_credentials",
                title: "Wildcard CORS with an ineffective credentials flag",
                severity: "info",
                category: "cors",
                confidence: "high",
                description: "Response sets Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true. Browsers reject credentialed reads with this combination; review whether anonymous cross-origin access is intended.".into(),
                evidence: "Access-Control-Allow-Origin: * / Access-Control-Allow-Credentials: true".into(),
                remediation: "Allowlist trusted origins when credentialed sharing is needed, or remove the misleading credentials flag.",
            });
        }

        if ex.summary.method.eq_ignore_ascii_case("GET") && (200..300).contains(&status)
            && !decoded_body.is_empty()
            && header_value(&ex.req_headers, "authorization").is_some_and(|value| !value.trim().is_empty())
            && matches!(media, PassiveResponseMedia::Html | PassiveResponseMedia::Json)
        {
            let cache_values: Vec<_> = ex.resp_headers.iter()
                .filter(|header| header.name.eq_ignore_ascii_case("cache-control"))
                .map(|header| header.value.as_str()).collect();
            if let Some(directive) = authenticated_shared_cache_directive(&cache_values) {
                out.push(CandidateFinding {
                    rule_id: "passive.authenticated_shared_cache",
                    title: "Authenticated response permits shared caching",
                    severity: "medium",
                    category: "cache",
                    confidence: "medium",
                    description: "A successful HTML or JSON GET response to an Authorization-bearing request has a shared-cache-enabling Cache-Control directive. This is a policy lead; the scanner has not shown that the body is user-specific or that a shared cache stores it.".into(),
                    evidence: format!("GET {}: Authorization present; Cache-Control: {directive}", ex.summary.path),
                    remediation: "Use Cache-Control: private or no-store for user-specific authenticated responses, and avoid shared-cache directives on them.",
                });
            }
        }

        if ex.summary.method.eq_ignore_ascii_case("GET") && (200..300).contains(&status)
            && !decoded_body.is_empty() && matches!(media, PassiveResponseMedia::Html | PassiveResponseMedia::Json)
            && ex.resp_headers.iter().any(|header| header.name.eq_ignore_ascii_case("set-cookie"))
            && header_value(&ex.req_headers, "authorization").is_none()
        {
            let cache_values: Vec<_> = ex.resp_headers.iter()
                .filter(|header| header.name.eq_ignore_ascii_case("cache-control"))
                .map(|header| header.value.as_str()).collect();
            if let Some(directive) = authenticated_shared_cache_directive(&cache_values) {
                out.push(CandidateFinding {
                    rule_id: "passive.set_cookie_shared_cache",
                    title: "Cookie-setting response permits shared caching",
                    severity: "low",
                    category: "cache",
                    confidence: "medium",
                    description: "A successful HTML or JSON GET response sets a cookie and declares a shared-cache-enabling policy. Set-Cookie alone does not prevent caching; this is a policy lead, not proof that a shared cache stored or replayed a session value.".into(),
                    evidence: format!("GET {}: Set-Cookie present; Cache-Control: {directive}", ex.summary.path),
                    remediation: "Use Cache-Control: private or no-store for cookie-setting responses that must not be shared.",
                });
            }
        }

        if ex.summary.scheme == "http" {
            if ex.resp_headers.iter().any(|header|
                header.name.eq_ignore_ascii_case("set-cookie")) {
                out.push(CandidateFinding {
                    rule_id: "passive.cleartext_cookie",
                    title: "Set-Cookie transmitted over cleartext HTTP",
                    severity: "medium",
                    category: "transport",
                    confidence: "high",
                    description: "The response sends a Set-Cookie field over an unencrypted HTTP connection. The scanner has not determined whether this cookie carries a session or sensitive value.".into(),
                    evidence: format!("Set-Cookie header #1 on http://{}:{}{}", ex.summary.host, ex.summary.port, ex.summary.path),
                    remediation: "Set cookies only on HTTPS responses and redirect HTTP requests before issuing cookies.",
                });
            }
        }

        let mut rejected_cookies = Vec::new();
        let mut unprotected_cookies = Vec::new();
        for (index, header) in ex.resp_headers.iter()
            .filter(|header| header.name.eq_ignore_ascii_case("set-cookie")).enumerate()
        {
            let ordinal = index + 1;
            let rejected = rejected_cookie_attributes(&header.value);
            if !rejected.is_empty() {
                rejected_cookies.push(format!("Set-Cookie header #{ordinal}: {}", rejected.join(", ")));
            }
            let mut missing = Vec::new();
            if !cookie_has_flag(&header.value, "HttpOnly") {
                missing.push("HttpOnly");
            }
            if ex.summary.scheme == "https" && !cookie_has_flag(&header.value, "Secure") {
                missing.push("Secure");
            }
            if !missing.is_empty() {
                unprotected_cookies.push(format!("Set-Cookie header #{ordinal} omits {}", missing.join(", ")));
            }
        }
        if !rejected_cookies.is_empty() {
            out.push(CandidateFinding {
                rule_id: "passive.rejected_cookie_attributes",
                title: "Cookie attributes conflict with browser acceptance rules",
                severity: "medium",
                category: "session",
                confidence: "high",
                description: "The listed Set-Cookie fields conflict with browser storage requirements.".into(),
                evidence: rejected_cookies.join("\n"),
                remediation: "Set Secure for Partitioned, SameSite=None, and prefixed cookies. Set HttpOnly for __Http- and __Host-Http- cookies. For __Host- cookies, also set Path=/ and omit Domain.",
            });
        }
        if !unprotected_cookies.is_empty() {
            out.push(CandidateFinding {
                rule_id: "passive.insecure_cookie",
                title: "Cookie missing protective flags",
                severity: "medium",
                category: "session",
                confidence: "high",
                description: "The listed Set-Cookie fields omit protective flags.".into(),
                evidence: unprotected_cookies.join("\n"),
                remediation: "Set HttpOnly, Secure, and SameSite attributes on sensitive cookies.",
            });
        }

        // Check directory listing exposure
        if ex.summary.method.eq_ignore_ascii_case("GET") && is_html
            && status == 200 && directory_listing_signature(decoded_body, &ex.summary.path) {
            out.push(CandidateFinding {
                rule_id: "passive.directory_listing",
                title: "Directory listing enabled",
                severity: "medium",
                category: "misconfiguration",
                confidence: "high",
                description: "Response has matching directory-index title and heading plus a file link inside a listing container.".into(),
                evidence: "GET returned HTTP 200 with a directory-index title, heading, and file link; filenames omitted (see linked exchange)".into(),
                remediation: "Disable autoindex / directory browsing on web servers.",
            });
        }

        out
    }
}

struct BuiltinSecretAndDisclosureCheck;

fn exposed_git_config(body: &str) -> bool {
    let mut in_core = false;
    for line in body.lines().take(1024) {
        let line = line.trim();
        if line.starts_with('[') {
            in_core = line.eq_ignore_ascii_case("[core]");
        } else if in_core {
            if let Some((name, value)) = line.split_once('=') {
                if name.trim().eq_ignore_ascii_case("repositoryformatversion")
                    && !value.trim().is_empty()
                    && value.trim().bytes().all(|byte| byte.is_ascii_digit())
                {
                    return true;
                }
            }
        }
    }
    false
}

fn exposed_git_head(body: &str) -> bool {
    let body = body.trim_end_matches(['\r', '\n']);
    let Some(reference) = body.strip_prefix("ref: refs/heads/") else {
        return false;
    };
    !reference.is_empty()
        && reference.len() <= 255
        && !reference.starts_with('.')
        && !reference.ends_with('/')
        && !reference.contains("..")
        && !reference.contains("//")
        && !reference.contains('@')
        && reference.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
}

fn exposed_git_index(body: &[u8]) -> bool {
    // Git's network-order index header is DIRC, version 2-4, then entry count.
    // A checksum rejects SPA fallbacks and arbitrary DIRC-prefixed content.
    if body.len() < 96 || body.len() > 512 * 1024 || &body[..4] != b"DIRC" {
        return false;
    }
    let version = u32::from_be_bytes(body[4..8].try_into().expect("four-byte version"));
    let entries = u32::from_be_bytes(body[8..12].try_into().expect("four-byte entry count"));
    let first_mode = u32::from_be_bytes(body[36..40].try_into().expect("four-byte file mode"));
    if !(2..=4).contains(&version) || entries == 0 || entries > 100_000
        || entries as usize > (body.len() - 32) / 62
        || !matches!(first_mode & 0o170000, 0o100000 | 0o120000 | 0o160000) {
        return false;
    }
    let sha1_payload = body.len() - 20;
    if Sha1::digest(&body[..sha1_payload])[..] == body[sha1_payload..] {
        return true;
    }
    let sha256_payload = body.len() - 32;
    Sha256::digest(&body[..sha256_payload])[..] == body[sha256_payload..]
}

fn exposed_sqlite_database(body: &[u8]) -> bool {
    if body.len() < 512 || !body.starts_with(b"SQLite format 3\0") {
        return false;
    }
    let encoded_page_size = u16::from_be_bytes([body[16], body[17]]) as usize;
    let page_size = if encoded_page_size == 1 { 65_536 } else { encoded_page_size };
    if !page_size.is_power_of_two() || !(512..=65_536).contains(&page_size)
        || body.len() % page_size != 0
        || !matches!(body[18], 1 | 2)
        || !matches!(body[19], 1 | 2)
        || page_size.saturating_sub(body[20] as usize) < 480
        || body[21..24] != [64, 32, 32]
        || body[72..92].iter().any(|byte| *byte != 0)
        || !matches!(body[100], 0x05 | 0x0d) {
        return false;
    }
    let schema_format = u32::from_be_bytes(body[44..48].try_into().expect("four-byte schema format"));
    let text_encoding = u32::from_be_bytes(body[56..60].try_into().expect("four-byte text encoding"));
    (1..=4).contains(&schema_format) && (1..=3).contains(&text_encoding)
}

fn exposed_dotenv(body: &str) -> bool {
    let mut assignments = 0usize;
    let mut sensitive_key = false;
    for line in body.lines().take(1024) {
        let line = line.trim();
        if line.starts_with('<') {
            return false;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if value.trim().is_empty()
            || !key.as_bytes().first().is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
            || !key.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            continue;
        }
        assignments += 1;
        let upper = key.to_ascii_uppercase();
        sensitive_key |= upper.contains("PASSWORD")
            || upper.contains("SECRET")
            || upper.contains("TOKEN")
            || upper.contains("API_KEY")
            || matches!(upper.as_str(), "DATABASE_URL" | "APP_KEY" | "AWS_ACCESS_KEY_ID");
        if assignments >= 2 && sensitive_key {
            return true;
        }
    }
    false
}

fn exposed_htpasswd(body: &str) -> bool {
    if body.is_empty() || body.len() > 64 * 1024 { return false; }
    let hash = Regex::new(r"^(?:\$2y\$[0-9]{2}\$[./A-Za-z0-9]{53}|\$apr1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}|\{SHA\}[A-Za-z0-9+/]{27}=)$")
        .expect("htpasswd hash regex");
    let mut records = 0usize;
    for line in body.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() { continue; }
        let Some((username, encoded)) = line.split_once(':') else { return false; };
        if username.is_empty() || username.len() > 64
            || !username.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            || !hash.is_match(encoded)
            || (encoded.starts_with("$2y$")
                && !encoded[4..6].parse::<u8>().is_ok_and(|cost| (4..=17).contains(&cost))) {
            return false;
        }
        records += 1;
        if records > 1024 { return false; }
    }
    records > 0
}

fn xml_open_tag(body: &str, name: &str) -> bool {
    let tag = format!("<{name}");
    body.match_indices(&tag).any(|(index, _)| body.as_bytes().get(index + tag.len())
        .is_some_and(|byte| *byte == b'>' || *byte == b'/' || byte.is_ascii_whitespace()))
}

fn exposed_web_config(body: &str) -> bool {
    if body.len() > 65_536 || body.contains("<!DOCTYPE") || body.contains("<!ENTITY") {
        return false;
    }
    let mut visible = String::with_capacity(body.len());
    let mut rest = body;
    while !rest.is_empty() {
        let comment = rest.find("<!--").map(|index| (index, "<!--", "-->"));
        let cdata = rest.find("<![CDATA[").map(|index| (index, "<![CDATA[", "]]>"));
        let next = [comment, cdata].into_iter().flatten().min_by_key(|item| item.0);
        let Some((index, start, end)) = next else {
            visible.push_str(rest);
            break;
        };
        visible.push_str(&rest[..index]);
        let Some(after) = rest[index + start.len()..].find(end) else { return false; };
        rest = &rest[index + start.len() + after + end.len()..];
    }
    let mut body = visible.trim();
    if let Some(rest) = body.strip_prefix("<?xml") {
        let Some((_, after_prolog)) = rest.split_once("?>") else { return false; };
        body = after_prolog.trim();
    }
    if !body.starts_with("<configuration>") || !body.ends_with("</configuration>") {
        return false;
    }
    ["appSettings", "connectionStrings", "system.web", "system.webServer"]
        .iter().any(|section| xml_open_tag(body, section))
}

fn exposed_appsettings_credentials(body: &str) -> bool {
    if body.len() > 65_536 { return false; }
    let Ok(serde_json::Value::Object(settings)) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    let Some(serde_json::Value::Object(connections)) = settings.iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("ConnectionStrings"))
        .map(|(_, value)| value) else { return false; };
    connections.values().filter_map(serde_json::Value::as_str).any(|value| {
        value.split(';').any(|part| {
            let Some((name, secret)) = part.split_once('=') else { return false; };
            (name.trim().eq_ignore_ascii_case("Password") || name.trim().eq_ignore_ascii_case("Pwd"))
                && !secret.trim().is_empty()
        })
    })
}

fn exposed_actuator_env_value(body: &str) -> bool {
    if body.len() > 256 * 1024 { return false; }
    let Ok(serde_json::Value::Object(env)) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    if !env.get("activeProfiles").is_some_and(serde_json::Value::is_array)
        || !env.get("defaultProfiles").is_some_and(serde_json::Value::is_array) {
        return false;
    }
    let Some(sources) = env.get("propertySources").and_then(serde_json::Value::as_array) else {
        return false;
    };
    sources.iter().any(|source| {
        let Some(source) = source.as_object() else { return false; };
        if !source.get("name").is_some_and(serde_json::Value::is_string) { return false; }
        let Some(properties) = source.get("properties").and_then(serde_json::Value::as_object) else {
            return false;
        };
        properties.iter().any(|(name, property)| {
            let normalized = name.to_ascii_lowercase().replace(['.', '-', '_'], " ");
            let sensitive = normalized.split_whitespace().any(|word| matches!(word,
                "password" | "passwd" | "secret" | "token" | "apikey" | "credential"));
            if !sensitive { return false; }
            let Some(value) = property.get("value").and_then(serde_json::Value::as_str) else {
                return false;
            };
            let value = value.trim();
            value.len() >= 4
                && !value.bytes().all(|byte| byte == b'*')
                && !matches!(value.to_ascii_lowercase().as_str(), "redacted" | "<redacted>" | "[redacted]" | "null")
        })
    })
}

fn exposed_phpinfo_html(body: &str) -> bool {
    if body.len() > 512 * 1024 { return false; }
    let title = Regex::new(r"(?is)<title\s*>\s*phpinfo\(\)\s*</title\s*>").expect("phpinfo title regex");
    let version = Regex::new(r"(?is)<h1\b[^>]*>\s*PHP\s+Version\s+\d+\.\d+(?:\.\d+)?\b[^<]*</h1\s*>")
        .expect("phpinfo version regex");
    let configuration_row = Regex::new(r#"(?is)<td\b[^>]*\bclass\s*=\s*["']?e["']?[^>]*>\s*(?:System|Loaded Configuration File)\b"#)
        .expect("phpinfo configuration row regex");
    title.is_match(body) && version.is_match(body) && configuration_row.is_match(body)
}

/// A Prometheus text exposition: `# TYPE` declarations with a known metric type and sample
/// lines for the declared names. Requires three declared families that each have a numeric
/// sample, so a page that merely mentions the format is not a metrics endpoint.
fn exposed_prometheus_metrics(body: &str) -> bool {
    if body.len() > 2 * 1024 * 1024 { return false; }
    let mut declared: Vec<&str> = Vec::new();
    let mut sampled = HashSet::new();
    for line in body.lines().take(20_000) {
        let line = line.trim_end();
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_ascii_whitespace();
            let (Some(name), Some(kind), None) = (parts.next(), parts.next(), parts.next()) else { continue; };
            if matches!(kind, "counter" | "gauge" | "histogram" | "summary" | "untyped")
                && prometheus_metric_name(name)
                && declared.len() < 4096
            {
                declared.push(name);
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') { continue; }
        let name_end = line.find(|c: char| c == '{' || c == ' ').unwrap_or(line.len());
        let name = &line[..name_end];
        if !prometheus_metric_name(name) { return false; }
        let Some(value) = line.rsplit_once('}').map(|(_, v)| v).or_else(|| line.split_once(' ').map(|(_, v)| v)) else { return false; };
        let Some(value) = value.split_ascii_whitespace().next() else { return false; };
        if value.parse::<f64>().is_err() && !matches!(value, "NaN" | "+Inf" | "-Inf") { return false; }
        let family = declared.iter().find(|d| {
            name == **d || name.strip_prefix(**d).is_some_and(|suffix| matches!(suffix, "_bucket" | "_sum" | "_count" | "_total"))
        });
        if let Some(family) = family { sampled.insert(*family); }
    }
    sampled.len() >= 3
}

fn prometheus_metric_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

fn exposed_apache_server_status(body: &str) -> bool {
    if body.len() > 64 * 1024 { return false; }
    let mut version = 0;
    let mut uptime = 0;
    let mut busy = 0;
    let mut idle = 0;
    let mut scoreboard = 0;
    for line in body.lines().take(128) {
        let Some((key, value)) = line.split_once(':') else { continue; };
        let value = value.trim();
        match key {
            "ServerVersion" if value == "Apache" || value.starts_with("Apache/") => version += 1,
            "ServerUptimeSeconds" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => uptime += 1,
            "BusyWorkers" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => busy += 1,
            "IdleWorkers" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => idle += 1,
            "Scoreboard" if !value.is_empty() && value.len() <= 4096
                && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.".contains(&b)) => scoreboard += 1,
            _ => {},
        }
    }
    [version, uptime, busy, idle, scoreboard].iter().all(|count| *count == 1)
}

fn exposed_source_map(body: &[u8]) -> bool {
    if body.len() > 512 * 1024 { return false; }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    if map.get("version").and_then(serde_json::Value::as_u64) != Some(3)
        || map.get("mappings").and_then(serde_json::Value::as_str).is_none() {
        return false;
    }
    let Some(sources) = map.get("sources").and_then(serde_json::Value::as_array) else { return false; };
    let Some(contents) = map.get("sourcesContent").and_then(serde_json::Value::as_array) else { return false; };
    if sources.is_empty() || sources.len() > 256 || sources.len() != contents.len() { return false; }
    sources.iter().zip(contents).any(|(source, content)| {
        source.as_str().is_some_and(|name| !name.is_empty() && name.len() <= 2048)
            && content.as_str().is_some_and(|text| !text.trim().is_empty())
    })
}

impl PassiveCheck for BuiltinSecretAndDisclosureCheck {
    fn id(&self) -> &'static str { "passive.secrets_and_disclosures" }
    fn inspect(&self, ex: &ExchangeDetail, decoded_body: &str, decoded_bytes: &[u8]) -> Vec<CandidateFinding> {
        let mut out = Vec::new();

        if ex.summary.method.eq_ignore_ascii_case("GET")
            && ex.summary.path.to_ascii_lowercase().ends_with(".map")
            && ex.summary.status_code == Some(200)
            && !ex.req_headers.iter().any(|header|
                header.name.eq_ignore_ascii_case("authorization")
                    || header.name.eq_ignore_ascii_case("cookie"))
            && exposed_source_map(decoded_bytes)
        {
            out.push(CandidateFinding {
                rule_id: "passive.embedded_source_map",
                title: "Source map exposes embedded original source",
                severity: "low",
                category: "disclosure",
                confidence: "high",
                description: "An unauthenticated GET returned a version-3 source map with nonempty original source text in sourcesContent. Sensitive contents were not inferred.".into(),
                evidence: "GET of a .map response returned HTTP 200 with embedded original source text; source names and contents omitted (see linked exchange)".into(),
                remediation: "Review whether original source text should be publicly served; remove secrets from source and restrict or omit unnecessary production source maps.",
            });
        }

        if ex.summary.method.eq_ignore_ascii_case("GET")
            && ex.summary.path == "/.git/config"
            && ex.summary.status_code == Some(200)
            && !ex.summary.content_type.to_ascii_lowercase().contains("html")
            && exposed_git_config(decoded_body)
        {
            out.push(CandidateFinding {
                rule_id: "passive.exposed_git_config",
                title: "Git repository configuration exposed",
                severity: "high",
                category: "disclosure",
                confidence: "high",
                description: "The root .git/config endpoint returned a recognizable Git repository configuration file.".into(),
                evidence: "GET /.git/config returned HTTP 200 with [core] repositoryformatversion; file contents omitted (see linked exchange)".into(),
                remediation: "Block web access to the .git directory and remove any exposed repository data from public assets.".into(),
            });
        }
        if ex.summary.method.eq_ignore_ascii_case("GET")
            && ex.summary.path == "/.git/HEAD"
            && ex.summary.status_code == Some(200)
            && !ex.summary.content_type.to_ascii_lowercase().contains("html")
            && exposed_git_head(decoded_body)
        {
            out.push(CandidateFinding {
                rule_id: "passive.exposed_git_head",
                title: "Git HEAD file exposed",
                severity: "medium",
                category: "disclosure",
                confidence: "high",
                description: "The root .git/HEAD endpoint returned a recognizable symbolic branch reference; the response does not by itself prove repository objects are accessible.".into(),
                evidence: "GET /.git/HEAD returned HTTP 200 with a Git branch reference; reference omitted (see linked exchange)".into(),
                remediation: "Block web access to the .git directory and remove exposed repository data from public assets.".into(),
            });
        }
        if ex.summary.method.eq_ignore_ascii_case("GET")
            && ex.summary.path == "/.git/index"
            && ex.summary.query.is_empty()
            && ex.summary.status_code == Some(200)
            && !ex.summary.content_type.to_ascii_lowercase().contains("html")
            && exposed_git_index(decoded_bytes)
        {
            out.push(CandidateFinding {
                rule_id: "passive.exposed_git_index",
                title: "Git index file exposed",
                severity: "high",
                category: "disclosure",
                confidence: "high",
                description: "The root .git/index endpoint returned a checksummed Git index with at least one entry; repository objects may also be reachable.".into(),
                evidence: "GET /.git/index returned HTTP 200 with a valid Git index header and checksum; file names and contents omitted (see linked exchange)".into(),
                remediation: "Block web access to the .git directory and review any exposed repository data.",
            });
        }
        if ex.summary.method.eq_ignore_ascii_case("GET")
            && ex.summary.status_code == Some(200)
            && !ex.summary.content_type.to_ascii_lowercase().contains("html")
            && exposed_sqlite_database(decoded_bytes)
        {
            out.push(CandidateFinding {
                rule_id: "passive.exposed_sqlite_database",
                title: "SQLite database file exposed",
                severity: "medium",
                category: "disclosure",
                confidence: "high",
                description: "A GET response returned a complete SQLite database file. The scanner has not inspected its tables for sensitive records.".into(),
                evidence: "HTTP 200 response has a SQLite database header and whole-page body; table names and contents omitted (see linked exchange)".into(),
                remediation: "Remove unintended public database downloads and review the file for sensitive data.",
            });
        }
        if ex.summary.method.eq_ignore_ascii_case("GET")
            && ex.summary.path == "/.env"
            && ex.summary.status_code == Some(200)
            && !ex.summary.content_type.to_ascii_lowercase().contains("html")
            && exposed_dotenv(decoded_body)
        {
            out.push(CandidateFinding {
                rule_id: "passive.exposed_dotenv",
                title: "Environment configuration file exposed",
                severity: "high",
                category: "disclosure",
                confidence: "high",
                description: "The root .env endpoint returned assignment-formatted configuration with a sensitive key name.".into(),
                evidence: "GET /.env returned HTTP 200 with multiple assignments and a sensitive key name; values omitted (see linked exchange)".into(),
                remediation: "Block web access to .env files, remove exposed configuration from public assets, and rotate any exposed credentials.".into(),
            });
        }
        if ex.summary.method.eq_ignore_ascii_case("GET")
            && ex.summary.path == "/.htpasswd"
            && ex.summary.query.is_empty()
            && ex.summary.status_code == Some(200)
            && !ex.summary.content_type.to_ascii_lowercase().contains("html")
            && exposed_htpasswd(decoded_body)
        {
            out.push(CandidateFinding {
                rule_id: "passive.exposed_htpasswd",
                title: "HTTP Basic authentication password file exposed",
                severity: "high",
                category: "disclosure",
                confidence: "high",
                description: "The root .htpasswd endpoint returned recognizable username and password-hash records.".into(),
                evidence: "GET /.htpasswd returned HTTP 200 with password-file records; usernames and hashes omitted (see linked exchange)".into(),
                remediation: "Keep password files outside the web document root, block HTTP access, and rotate exposed credentials.",
            });
        }
        if ex.summary.method.eq_ignore_ascii_case("GET")
            && ex.summary.path == "/web.config"
            && ex.summary.status_code == Some(200)
            && !ex.summary.content_type.to_ascii_lowercase().contains("html")
            && exposed_web_config(decoded_body)
        {
            out.push(CandidateFinding {
                rule_id: "passive.exposed_web_config",
                title: "ASP.NET web configuration file exposed",
                severity: "high",
                category: "disclosure",
                confidence: "high",
                description: "The root web.config endpoint returned a recognizable ASP.NET configuration document.".into(),
                evidence: "GET /web.config returned HTTP 200 with a configuration root and recognized settings section; values omitted (see linked exchange)".into(),
                remediation: "Block web access to web.config files and review any exposed configuration values or credentials.".into(),
            });
        }
        if ex.summary.method.eq_ignore_ascii_case("GET")
            && ex.summary.path == "/appsettings.json"
            && ex.summary.status_code == Some(200)
            && ex.summary.content_type.to_ascii_lowercase().contains("json")
            && exposed_appsettings_credentials(decoded_body)
        {
            out.push(CandidateFinding {
                rule_id: "passive.exposed_appsettings_credentials",
                title: "ASP.NET appsettings connection credential exposed",
                severity: "high",
                category: "disclosure",
                confidence: "high",
                description: "The root appsettings.json endpoint returned a ConnectionStrings entry containing a nonempty password field.".into(),
                evidence: "GET /appsettings.json returned HTTP 200 with a credential-bearing ConnectionStrings entry; names and values omitted (see linked exchange)".into(),
                remediation: "Block public access to appsettings.json and rotate any exposed connection credentials.".into(),
            });
        }
        if ex.summary.method.eq_ignore_ascii_case("GET")
            && ex.summary.path == "/actuator/env"
            && ex.summary.query.is_empty()
            && ex.summary.status_code == Some(200)
            && ex.summary.content_type.to_ascii_lowercase().contains("json")
            && exposed_actuator_env_value(decoded_body)
        {
            out.push(CandidateFinding {
                rule_id: "passive.exposed_actuator_env_value",
                title: "Spring Actuator environment value disclosed",
                severity: "high",
                category: "disclosure",
                confidence: "high",
                description: "The Actuator env endpoint returned a recognizable environment report with an unmasked value under a sensitive property name.".into(),
                evidence: "GET /actuator/env returned HTTP 200 with an unmasked sensitive property value; name and value omitted (see linked exchange)".into(),
                remediation: "Restrict Actuator env access, sanitize sensitive values, and review credentials exposed to the scan identity.".into(),
            });
        }
        if ex.summary.method.eq_ignore_ascii_case("GET")
            && ex.summary.path == "/phpinfo.php"
            && ex.summary.status_code == Some(200)
            && ex.summary.content_type.to_ascii_lowercase().contains("html")
            && exposed_phpinfo_html(decoded_body)
        {
            out.push(CandidateFinding {
                rule_id: "passive.exposed_phpinfo",
                title: "PHP configuration page exposed",
                severity: "medium",
                category: "disclosure",
                confidence: "high",
                description: "The root phpinfo.php endpoint returned a recognizable PHP runtime configuration page.".into(),
                evidence: "GET /phpinfo.php returned HTTP 200 with phpinfo title, version heading, and configuration table; values omitted (see linked exchange)".into(),
                remediation: "Remove public phpinfo pages or restrict access to authorized administrators.".into(),
            });
        }
        if ex.summary.method.eq_ignore_ascii_case("GET")
            && ex.summary.path == "/server-status"
            && ex.summary.query == "auto"
            && ex.summary.status_code == Some(200)
            && ex.summary.content_type.to_ascii_lowercase().contains("text/plain")
            && exposed_apache_server_status(decoded_body)
        {
            out.push(CandidateFinding {
                rule_id: "passive.exposed_apache_server_status",
                title: "Apache server status page exposed",
                severity: "medium",
                category: "disclosure",
                confidence: "high",
                description: "The root server-status?auto endpoint returned a recognizable Apache worker-status report.".into(),
                evidence: "GET /server-status?auto returned HTTP 200 with Apache status fields; server details omitted (see linked exchange)".into(),
                remediation: "Restrict the Apache mod_status handler to authorized operators or trusted networks.".into(),
            });
        }

        if ex.summary.method.eq_ignore_ascii_case("GET")
            && ex.summary.path == "/metrics"
            && ex.summary.query.is_empty()
            && ex.summary.status_code == Some(200)
            && !ex.summary.content_type.to_ascii_lowercase().contains("html")
            && exposed_prometheus_metrics(decoded_body)
        {
            out.push(CandidateFinding {
                rule_id: "passive.exposed_prometheus_metrics",
                title: "Prometheus metrics endpoint exposed",
                severity: "low",
                category: "disclosure",
                confidence: "high",
                description: "The root metrics endpoint returned a Prometheus text exposition with typed metric families and samples. Such reports commonly reveal runtime, route, and usage details.".into(),
                evidence: "GET /metrics returned HTTP 200 with typed Prometheus metric families; names and values omitted (see linked exchange)".into(),
                remediation: "Serve the metrics endpoint on an internal listener or require authentication from the monitoring system.".into(),
            });
        }

        // Detect leaked secret-like tokens in responses
        type SecretPattern = (&'static str, &'static str, regex::bytes::Regex);
        static PATTERNS: OnceLock<[SecretPattern; 3]> = OnceLock::new();
        let patterns = PATTERNS.get_or_init(|| [
            ("passive.leaked_aws_key", "Potential AWS Access Key in response", r"AKIA[0-9A-Z]{16}"),
            ("passive.leaked_private_key", "Private key material in response", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
            ("passive.leaked_secret_token", "Potential secret/API token exposed in response", r#"(?i)(api[_-]?key|secret[_-]?token|bearer_secret)\s*[:=]\s*["']?[A-Za-z0-9_\-]{16,}"#),
        ].map(|(rule, title, pattern)| {
            (rule, title, regex::bytes::Regex::new(pattern).expect("built-in disclosure pattern"))
        }));

        for (rule_id, title, re) in patterns {
            if let Some(m) = re.find(decoded_bytes) {
                out.push(CandidateFinding {
                    rule_id,
                    title,
                    severity: "high",
                    category: "disclosure",
                    confidence: "medium",
                    description: "Response body contains a pattern matching sensitive credential or key material.".into(),
                    evidence: format!(
                        "Matched at decoded response-body byte offset {}; value omitted (see linked exchange)",
                        m.start()
                    ),
                    remediation: "Remove embedded credentials/secrets from client-visible responses and rotate exposed keys.",
                });
            }
        }

        // Detect unsigned JWT (alg: none) in request or response headers
        let combined = format!("{}\n{}", ex.req_text, ex.resp_text);
        if combined.contains("eyJhbGciOiJub25l") || combined.contains("eyJhbGciOiJOT05F") {
            out.push(CandidateFinding {
                rule_id: "passive.jwt_alg_none",
                title: "Unsigned JWT (alg: none) observed",
                severity: "high",
                category: "auth",
                confidence: "high",
                description: "A JWT header declaring alg=none was observed in traffic.".into(),
                evidence: "JWT header prefix eyJhbGciOiJub25l detected".into(),
                remediation: "Reject unsigned JWTs and enforce an explicit asymmetric/HMAC algorithm allowlist.",
            });
        }

        // Detect stack traces / verbose SQL errors
        let error_markers = [
            "Traceback (most recent call last):",
            "SQLSTATE[",
            "syntax error at or near",
            "ORA-00933",
            "java.lang.NullPointerException",
        ];
        for marker in error_markers {
            if decoded_body.contains(marker) {
                out.push(CandidateFinding {
                    rule_id: "passive.verbose_error",
                    title: "Verbose stack trace or database error disclosed",
                    severity: "medium",
                    category: "disclosure",
                    confidence: "high",
                    description: "Response discloses internal exception or database diagnostic details.".into(),
                    evidence: format!("Matched diagnostic marker: {marker}"),
                    remediation: "Return generic error responses externally and log diagnostics server-side.",
                });
                break;
            }
        }

        out
    }
}

fn is_site_wide_passive_rule(rule_id: &str) -> bool {
    matches!(
        rule_id,
        "passive.missing_csp"
            | "passive.empty_csp"
            | "passive.missing_hsts"
            | "passive.disabled_hsts"
            | "passive.invalid_hsts"
            | "passive.missing_x_content_type_options"
            | "passive.missing_clickjacking_protection"
            | "passive.server_version_disclosure"
            | "passive.cleartext_http"
    )
}

fn passive_body(detail: &ExchangeDetail) -> (BodyInspection, Vec<u8>) {
    let Some((_, offset, _)) = find_header_end(&detail.resp_raw) else {
        return (BodyInspection::DecodeFailed, Vec::new());
    };
    if detail.summary.method.eq_ignore_ascii_case("HEAD")
        || matches!(detail.summary.status_code, Some(100..=199 | 204 | 304))
    {
        return (BodyInspection::Empty, Vec::new());
    }
    decode_passive_body(
        &detail.resp_raw,
        &detail.resp_headers,
        offset,
        detail.summary.truncated,
        spidertron_core::http::DEFAULT_MAX_DECODED_BYTES,
    )
}

fn decode_passive_body(
    raw: &[u8],
    headers: &[spidertron_core::http::RawHeader],
    offset: usize,
    capture_truncated: bool,
    limit: usize,
) -> (BodyInspection, Vec<u8>) {
    if offset == raw.len() {
        return (
            if capture_truncated {
                BodyInspection::PrefixOnly
            } else {
                BodyInspection::Empty
            },
            Vec::new(),
        );
    }

    let Ok(view) = spidertron_core::http::inspected_body_view_bounded(raw, headers, offset, limit) else {
        return (BodyInspection::UnsupportedEncoding, Vec::new());
    };
    if view.decoding_failed {
        return (BodyInspection::DecodeFailed, Vec::new());
    }
    let state = if capture_truncated || view.truncated {
        BodyInspection::PrefixOnly
    } else if view.bytes.is_empty() {
        BodyInspection::Empty
    } else {
        BodyInspection::Complete
    };
    (state, view.bytes)
}

/// Run all built-in passive analyzers asynchronously over a recorded exchange, deduplicating findings per `(project, exchange, rule_id)`.
pub fn run_passive_checks(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    project_id: &str,
    exchange_id: &str,
    task_id: Option<String>,
) -> Vec<FindingRecord> {
    run_passive_checks_with_dedup(store, events, project_id, exchange_id, task_id, None, None)
}

/// Run built-in passive analyzers with optional origin-level deduplication for site-wide header/transport rules
/// (used by Quickscan so crawling 40 pages on one host doesn't emit 40 duplicate header findings).
pub fn run_passive_checks_with_dedup(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    project_id: &str,
    exchange_id: &str,
    task_id: Option<String>,
    mut origin_rule_seen: Option<&mut HashSet<(String, String)>>,
    mut coverage: Option<&mut Vec<PassiveCheckCoverage>>,
) -> Vec<FindingRecord> {
    let Ok(Some(detail)) = store.get_exchange(project_id, exchange_id) else {
        return Vec::new();
    };
    if detail.resp_raw.is_empty() {
        return Vec::new();
    }

    let (body_inspection, decoded_bytes) = passive_body(&detail);
    let decoded_body = String::from_utf8_lossy(&decoded_bytes);

    let checks: Vec<Box<dyn PassiveCheck>> = vec![
        Box::new(BuiltinSecurityHeadersCheck),
        Box::new(BuiltinSecretAndDisclosureCheck),
    ];

    let origin_key = format!(
        "{}://{}:{}",
        detail.summary.scheme, detail.summary.host, detail.summary.port
    );

    let mut created = Vec::new();
    for check in checks {
        let before = created.len();
        let mut sample = PassiveResponseCoverage { body_inspection: Some(body_inspection), ..Default::default() };
        let candidates = check.inspect_with_coverage(&detail, &decoded_body, &decoded_bytes,
            coverage.as_ref().map(|_| &mut sample));
        sample.signals_detected = candidates.len() as u32;
        for cand in candidates {
            let site_rule_key = (origin_rule_seen.is_some() && is_site_wide_passive_rule(cand.rule_id))
                .then(|| (origin_key.clone(), cand.rule_id.to_string()));
            if origin_rule_seen.as_ref().is_some_and(|seen|
                site_rule_key.as_ref().is_some_and(|key| seen.contains(key))) {
                sample.findings_suppressed = sample.findings_suppressed.saturating_add(1);
                continue;
            }
            match store.finding_exists(project_id, exchange_id, cand.rule_id) {
                Ok(true) => {
                    if let (Some(seen), Some(key)) = (origin_rule_seen.as_deref_mut(), site_rule_key.as_ref()) {
                        seen.insert(key.clone());
                    }
                    sample.findings_suppressed = sample.findings_suppressed.saturating_add(1);
                    continue;
                }
                Err(_) => {
                    sample.storage_errors = sample.storage_errors.saturating_add(1);
                    continue;
                }
                Ok(false) => {}
            }
            let rec = FindingRecord {
                id: new_id(),
                project_id: project_id.to_string(),
                exchange_id: Some(exchange_id.to_string()),
                rule_id: cand.rule_id.to_string(),
                title: cand.title.to_string(),
                severity: cand.severity.to_string(),
                category: cand.category.to_string(),
                confidence: cand.confidence.to_string(),
                description: cand.description,
                evidence: cand.evidence,
                remediation: cand.remediation.to_string(),
                status: "open".into(),
                actor_name: "scanner-passive".into(),
                actor_kind: ActorKind::Engine,
                task_id: task_id.clone(),
                created_at_ms: now_ms(),
            };
            match store.insert_finding(&rec) {
                Ok(saved) => {
                    if let (Some(seen), Some(key)) = (origin_rule_seen.as_deref_mut(), site_rule_key.as_ref()) {
                        seen.insert(key.clone());
                    }
                    let _ = events.send(NodeEvent::FindingRecorded(saved.clone()));
                    created.push(saved);
                }
                Err(_) => {
                    sample.storage_errors = sample.storage_errors.saturating_add(1);
                }
            }
        }
        if let Some(ref mut rows) = coverage {
            let row = if let Some(row) = rows.iter_mut().find(|row| row.check_id == check.id()) {
                row
            } else {
                rows.push(PassiveCheckCoverage::new(check.id()));
                rows.last_mut().expect("new passive coverage row")
            };
            sample.exchange_id = exchange_id.to_string();
            sample.findings_created = (created.len() - before) as u32;
            row.finding_ids.extend(created[before..].iter().map(|finding| finding.id.clone()));
            row.record_response(sample);
        }
    }
    created
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveScanRequest {
    pub project_id: String,
    pub exchange_id: String,
    pub attribution: ActorAttribution,
    #[serde(default)]
    pub allow_state_changing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveScanSummary {
    #[serde(default)]
    pub check_registry_version: u32,
    pub probes_sent: usize,
    pub findings: Vec<FindingRecord>,
    #[serde(default)]
    pub check_coverage: Vec<ActiveCheckCoverage>,
    #[serde(default)]
    pub skipped_checks: Vec<String>,
    #[serde(default)]
    pub incomplete: bool,
}

fn stop_boolean_check(
    summary: &mut ActiveScanSummary,
    mut coverage: ActiveCheckCoverage,
    status: CheckCoverageStatus,
    reason: impl Into<String>,
    incomplete: bool,
) {
    let reason = reason.into();
    coverage.status = status;
    coverage.reason = Some(reason.clone());
    summary.skipped_checks.push(format!("active.boolean_sqli_string: {reason}"));
    summary.incomplete |= incomplete;
    summary.check_coverage.push(coverage);
}

/// Extended active audit runs bounded Boolean SQL, Unix and Windows file-read,
/// CORS, redirect, template-expression, POSIX shell-output, and numeric Boolean SQL checks.
/// Basic scanning remains the unchanged three-probe profile.
pub async fn run_extended_active_scan_with_limits(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest,
    max_probes: usize,
    rate_gate: Option<&RequestRateGate>,
    cancelled: Option<&AtomicBool>,
) -> Result<ActiveScanSummary, String> {
    run_extended_active_scan_with_oast(store, events, req, max_probes, rate_gate, cancelled, None).await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_extended_active_scan_with_oast(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest,
    max_probes: usize,
    rate_gate: Option<&RequestRateGate>,
    cancelled: Option<&AtomicBool>,
    oast: Option<&OastManager>,
) -> Result<ActiveScanSummary, String> {
    let (boolean_cap, traversal_cap, cors_cap, redirect_cap, template_cap, shell_cap) =
        (22, 24, 26, 28, 30, 32);
    let summary = run_boolean_active_scan_with_limits(
        Arc::clone(&store), events.clone(), req.clone(), max_probes.min(boolean_cap),
        rate_gate, cancelled,
    ).await?;
    let summary = crate::scanner_path_traversal::run_path_traversal_check(
        Arc::clone(&store), events.clone(), req.clone(), max_probes.min(traversal_cap),
        rate_gate, cancelled, summary,
    ).await?;
    let summary = crate::scanner_cors::run_cors_origin_check(
        Arc::clone(&store), events.clone(), req.clone(), max_probes.min(cors_cap),
        rate_gate, cancelled, summary,
    ).await?;
    let summary = crate::scanner_redirect::run_open_redirect_check(
        Arc::clone(&store), events.clone(), req.clone(), max_probes.min(redirect_cap),
        rate_gate, cancelled, summary,
    ).await?;
    let summary = crate::scanner_ssti::run_template_arithmetic_check(
        Arc::clone(&store), events.clone(), req.clone(), max_probes.min(template_cap),
        rate_gate, cancelled, summary,
    ).await?;
    let summary = crate::scanner_command::run_shell_arithmetic_check(
        Arc::clone(&store), events.clone(), req.clone(), max_probes.min(shell_cap),
        rate_gate, cancelled, summary,
    ).await?;
    let summary = crate::scanner_numeric_sql::run_numeric_boolean_check(
        Arc::clone(&store), events.clone(), req.clone(), max_probes.min(36), rate_gate, cancelled, summary,
    ).await?;
    let summary = crate::scanner_path_traversal::run_windows_path_traversal_check(
        Arc::clone(&store), events.clone(), req.clone(), max_probes.min(38), rate_gate, cancelled, summary,
    ).await?;
    crate::scanner_ssrf::run_http_oast_url_fetch_check(
        store, events, req, max_probes, rate_gate, cancelled, summary, oast,
    ).await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_intrusive_active_scan_with_oast(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest,
    max_probes: usize,
    rate_gate: Option<&RequestRateGate>,
    cancelled: Option<&AtomicBool>,
    oast: Option<&OastManager>,
) -> Result<ActiveScanSummary, String> {
    let summary = run_extended_active_scan_with_oast(
        Arc::clone(&store), events.clone(), req.clone(), max_probes.min(40),
        rate_gate, cancelled, oast,
    ).await?;
    let summary = crate::scanner_time_sql::run_pg_time_sql_check(
        Arc::clone(&store), events.clone(), req.clone(), max_probes.min(44), rate_gate, cancelled, summary,
    ).await?;
    let summary = crate::scanner_host::run_host_redirect_check(
        Arc::clone(&store), events.clone(), req.clone(), max_probes.min(46), rate_gate, cancelled, summary,
    ).await?;
    crate::scanner_host::run_forwarded_host_redirect_check(
        store, events, req, max_probes, rate_gate, cancelled, summary,
    ).await
}

async fn run_boolean_active_scan_with_limits(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest,
    max_probes: usize,
    rate_gate: Option<&RequestRateGate>,
    cancelled: Option<&AtomicBool>,
) -> Result<ActiveScanSummary, String> {
    let base = store.get_exchange(&req.project_id, &req.exchange_id)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "baseline exchange disappeared during audit".to_string())?;
    // Cover the same six validated values as basic audit before the extended
    // families; the job budget still governs every dispatched probe.
    let basic_cap = 18;
    let mut summary = run_active_scan_with_limits(
        Arc::clone(&store), events.clone(), req.clone(), max_probes.min(basic_cap), rate_gate, cancelled,
    ).await?;
    let post_opted_in = base.summary.method.eq_ignore_ascii_case("POST") && req.allow_state_changing;
    let form_names = post_opted_in.then(|| form_parameter_names(&base.req_raw)).flatten();
    let json_fields = if post_opted_in && form_names.is_none() {
        json_string_fields(&base.req_raw)
    } else { None };
    let is_post_form = form_names.is_some();
    let is_post_json = json_fields.is_some();
    let insertion_kind = if is_post_json { "json" }
        else if is_post_form { "form" } else { "query" };
    let mut coverage = ActiveCheckCoverage::new("active.boolean_sqli_string", &req.exchange_id, insertion_kind);
    let chosen = if base.summary.method.eq_ignore_ascii_case("GET") {
        let parts: Vec<_> = base.summary.query.split('&').take(6)
            .filter_map(|part| part.split_once('=')).collect();
        parts.iter().position(|(name, value)| !name.is_empty() && !value.is_empty())
            .map(|index| {
                let (name, value) = parts[index];
                let occurrence = parts[..index].iter().filter(|(prior, _)| *prior == name).count();
                (name.to_string(), value.to_string(), occurrence)
            })
    } else if is_post_form {
        find_header_end(&base.req_raw)
            .and_then(|(_, offset, _)| base.req_raw.get(offset..))
            .and_then(|body| {
                let parts: Vec<_> = body.split(|byte| *byte == b'&').take(6)
                    .filter_map(|part| {
                        let equal = part.iter().position(|byte| *byte == b'=')?;
                        Some((std::str::from_utf8(&part[..equal]).ok()?, &part[equal + 1..]))
                    }).collect();
                parts.iter().position(|(name, value)| !name.is_empty() && !value.is_empty()
                    && std::str::from_utf8(value).is_ok()).map(|index| {
                    let (name, value) = parts[index];
                    let occurrence = parts[..index].iter().filter(|(prior, _)| *prior == name).count();
                    (name.to_string(), std::str::from_utf8(value).unwrap().to_string(), occurrence)
                })
            })
    } else if is_post_json {
        json_fields.as_ref().and_then(|fields| fields.first()).and_then(|field| {
            let original = serde_json::from_slice::<String>(&base.req_raw[field.start..field.end]).ok()?;
            Some((format!("{}@{}", field.pointer, field.start), original, 0))
        })
    } else { None };
    let Some((param, original_value, occurrence)) = chosen else {
        stop_boolean_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "no valued query parameter or opted-in validated POST string value", false);
        return Ok(summary);
    };
    coverage.insertion_point = format!("{insertion_kind}:{param}");
    if summary.probes_sent < 3 || max_probes.saturating_sub(summary.probes_sent) < 4 {
        stop_boolean_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "four-request budget unavailable", true);
        return Ok(summary);
    }
    let baseline_body = bounded_text_body(&base.resp_raw);
    if base.summary.status_code != Some(200)
        || baseline_body.as_deref().is_none_or(str::is_empty) {
        stop_boolean_check(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "baseline is not a bounded successful response", false);
        return Ok(summary);
    }

    let variants = [
        ("true-1", "%27%20AND%20%271%27=%271", "' AND '1'='1"),
        ("false-1", "%27%20AND%20%271%27=%272", "' AND '1'='2"),
        ("true-2", "%27%20AND%20%272%27=%272", "' AND '2'='2"),
        ("false-2", "%27%20AND%20%272%27=%273", "' AND '2'='3"),
    ];
    let mut responses = Vec::with_capacity(4);
    for (label, encoded_suffix, raw_suffix) in variants {
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            stop_boolean_check(&mut summary, coverage, CheckCoverageStatus::Incomplete,
                "cancelled", true);
            return Ok(summary);
        }
        let pool_manager = crate::pools::global_pool_manager();
        let acquire = pool_manager.acquire_lease(
            store.as_ref(), &req.project_id, None, &base.summary.scheme, &base.summary.host,
            base.summary.port, &base.summary.path, true,
        );
        let admission = if let Some(flag) = cancelled {
            tokio::select! {
                result = acquire => Some(result),
                _ = async {
                    while !flag.load(Ordering::SeqCst) {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                } => None,
            }
        } else { Some(acquire.await) };
        let Some(admission) = admission else {
            stop_boolean_check(&mut summary, coverage, CheckCoverageStatus::Incomplete,
                "cancelled", true);
            return Ok(summary);
        };
        let lease = match admission {
            Ok(lease) => lease,
            Err(reason) => {
                stop_boolean_check(&mut summary, coverage, CheckCoverageStatus::Incomplete,
                    reason.to_string(), true);
                return Ok(summary);
            }
        };
        if let Some(gate) = rate_gate {
            if let Some(flag) = cancelled {
                tokio::select! {
                    _ = gate.wait() => {},
                    _ = async {
                        while !flag.load(Ordering::SeqCst) {
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        }
                    } => {
                        stop_boolean_check(&mut summary, coverage, CheckCoverageStatus::Incomplete,
                            "cancelled", true);
                        return Ok(summary);
                    },
                }
            } else { gate.wait().await; }
        }
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            stop_boolean_check(&mut summary, coverage, CheckCoverageStatus::Incomplete,
                "cancelled", true);
            return Ok(summary);
        }
        let live_rules = store.list_scope_rules(&req.project_id).map_err(|error| error.to_string())?;
        if !is_in_scope(&live_rules, &base.summary.scheme, &base.summary.host,
            base.summary.port, &base.summary.path, false) {
            stop_boolean_check(&mut summary, coverage, CheckCoverageStatus::Incomplete,
                "scope revoked", true);
            return Ok(summary);
        }
        let payload = format!("{original_value}{}", if is_post_json { raw_suffix } else { encoded_suffix });
        let raw_request = if is_post_json {
            mutate_json_string(&base.req_raw, 0, &payload)
                .ok_or_else(|| "recorded JSON POST changed during Boolean audit".to_string())?
        } else if is_post_form {
            mutate_form_param_occurrence(&base.req_raw, &param, occurrence, &payload)
                .ok_or_else(|| "recorded form POST changed during Boolean audit".to_string())?
        } else {
            mutate_query_param_occurrence(&base.req_raw, &param, occurrence, &payload, false)
                .ok_or_else(|| "recorded GET query changed during Boolean audit".to_string())?
        };
        let outcome = send_raw_request(Arc::clone(&store), events.clone(), ReplayRequestParams {
            project_id: req.project_id.clone(), target_host: base.summary.host.clone(),
            target_port: base.summary.port, use_tls: base.summary.scheme == "https",
            raw_request,
            auto_content_length: is_post_form || is_post_json, source: TrafficSource::Scanner,
            attribution: req.attribution.clone(), parent_exchange_id: Some(base.summary.id.clone()),
            run_passive: false, connect_ip: None, sni_override: None,
            protocol: Default::default(), raw_h2_headers: None, session_id: None,
            protected_fields: Vec::new(),
        }).await;
        summary.probes_sent += 1;
        coverage.probe_exchange_ids.push(outcome.exchange.id.clone());
        if let Some(ref lease) = lease {
            let timed_out = outcome.exchange.failure_stage.contains("timeout")
                || outcome.error_text.to_ascii_lowercase().contains("timeout");
            if matches!(crate::pools::global_pool_manager().record_outcome(
                store.as_ref(), &req.project_id, &lease.pool_id,
                outcome.exchange.status_code, timed_out,
            ), crate::pools::PoolOutcomeAction::PauseJob(_)) {
                stop_boolean_check(&mut summary, coverage, CheckCoverageStatus::Incomplete,
                    "resource pool paused", true);
                return Ok(summary);
            }
        }
        if outcome.raw_response.is_empty() {
            stop_boolean_check(&mut summary, coverage, CheckCoverageStatus::Error,
                format!("{label} returned no response"), true);
            return Ok(summary);
        }
        responses.push((label, outcome));
    }

    let baseline_body = baseline_body.expect("bounded baseline checked above");
    let baseline_type = base.summary.content_type.to_ascii_lowercase();
    let bodies: Option<Vec<String>> = responses.iter()
        .map(|(_, outcome)| bounded_text_body(&outcome.raw_response)).collect();
    let comparable = responses.iter().all(|(_, outcome)| {
        outcome.exchange.status_code == Some(200)
            && outcome.exchange.content_type.to_ascii_lowercase() == baseline_type
    }) && bodies.as_ref().is_some_and(|bodies|
        bodies.iter().all(|body| sql_error_signature(body).is_none()));
    let detected = comparable && bodies.as_ref().is_some_and(|bodies|
        bodies[0] == baseline_body && bodies[2] == baseline_body
        && bodies[1] == bodies[3] && bodies[1] != baseline_body);
    if detected {
        let evidence = format!(
            "Baseline exchange #{} ({}); true predicates #{} ({}) and #{} ({}) matched it; false predicates #{} ({}) and #{} ({}) matched each other but differed. All five responses had status 200 and the same content type.",
            base.summary.sequence_num, base.summary.id,
            responses[0].1.exchange.sequence_num, responses[0].1.exchange.id,
            responses[2].1.exchange.sequence_num, responses[2].1.exchange.id,
            responses[1].1.exchange.sequence_num, responses[1].1.exchange.id,
            responses[3].1.exchange.sequence_num, responses[3].1.exchange.id,
        );
        let rec = FindingRecord {
            id: new_id(), project_id: req.project_id.clone(),
            exchange_id: Some(responses[3].1.exchange.id.clone()),
            rule_id: "active.boolean_sqli_string".into(),
            title: "Boolean response differential consistent with SQL injection".into(),
            severity: "high".into(), category: "sqli".into(), confidence: "medium".into(),
            description: format!(
                "Two independent string-context SQL predicate pairs on parameter `{param}` produced stable true/false response groups at {}:{}{}. Review the query and response context before treating this as confirmed SQL injection.",
                base.summary.host, base.summary.port, base.summary.path,
            ),
            evidence,
            remediation: "Use parameterized database queries and validate untrusted input.".into(),
            status: "open".into(), actor_name: req.attribution.actor_name.clone(),
            actor_kind: req.attribution.actor_kind.clone(), task_id: req.attribution.task_id.clone(),
            created_at_ms: now_ms(),
        };
        if let Ok(saved) = store.insert_finding(&rec) {
            let _ = events.send(NodeEvent::FindingRecorded(saved.clone()));
            coverage.finding_ids.push(saved.id.clone());
            summary.findings.push(saved);
        } else {
            coverage.status = CheckCoverageStatus::Error;
            coverage.reason = Some("finding could not be persisted".into());
            summary.incomplete = true;
        }
    }
    if coverage.status != CheckCoverageStatus::Error {
        coverage.status = CheckCoverageStatus::Completed;
        if !comparable {
            coverage.reason = Some("probe responses were not comparable to baseline".into());
        }
    }
    summary.check_coverage.push(coverage);
    Ok(summary)
}

/// Active scanner running bounded verification probes strictly against explicitly in-scope targets.
/// Refuses out-of-scope targets and logs EVERY probe request+response into `exchanges`.
pub async fn run_active_scan(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest,
) -> Result<ActiveScanSummary, String> {
    run_active_scan_with_limits(store, events, req, usize::MAX, None, None).await
}

/// Reuse the existing probe engine for a bounded crawl audit.
pub async fn run_active_scan_with_limits(
    store: Arc<dyn ProjectStore>,
    events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest,
    max_probes: usize,
    rate_gate: Option<&RequestRateGate>,
    cancelled: Option<&AtomicBool>,
) -> Result<ActiveScanSummary, String> {
    let base = store
        .get_exchange(&req.project_id, &req.exchange_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("exchange {} not found", req.exchange_id))?;
    if base.req_raw.is_empty() || parse_raw_response(&base.resp_raw).is_err() {
        return Err("active scan requires a recorded request and valid baseline response".into());
    }

    let scope_rules = store
        .list_scope_rules(&req.project_id)
        .map_err(|e| e.to_string())?;
    let in_scope = is_in_scope(
        &scope_rules,
        &base.summary.scheme,
        &base.summary.host,
        base.summary.port,
        &base.summary.path,
        false, // Active scanning REQUIRES explicit include scope!
    );
    if !in_scope {
        return Err(format!(
            "active scan refused: {}://{}:{}{} is not explicitly in project scope",
            base.summary.scheme, base.summary.host, base.summary.port, base.summary.path
        ));
    }

    // A refused file request has no value to mutate; it gets the one path-level check,
    // whichever workflow asked for the audit.
    if crate::scanner_extension_filter::is_candidate(&base.summary) {
        return crate::scanner_extension_filter::run_extension_filter_scan(
            store, events, req, max_probes, rate_gate, cancelled).await;
    }

    // The basic profile has no meaningful mutation for a JSON number. Keep
    // the baseline eligible for the extended numeric differential without
    // silently treating this POST as a query-parameter request.
    if base.summary.method.eq_ignore_ascii_case("POST")
        && req.allow_state_changing
        && form_parameter_names(&base.req_raw).is_none()
        && json_string_fields(&base.req_raw).is_none()
        && json_number_fields(&base.req_raw).is_some()
    {
        let reason = "basic checks do not probe JSON number scalars";
        let check_ids = [
            "active.reflected_html_marker",
            "active.sql_error_anomaly",
            "active.header_injection_check",
        ];
        let check_coverage = check_ids.iter().map(|id| {
            let mut coverage = ActiveCheckCoverage::new(id, &base.summary.id, "json_number");
            coverage.reason = Some(reason.into());
            coverage
        }).collect();
        return Ok(ActiveScanSummary {
            check_registry_version: ACTIVE_CHECK_REGISTRY_VERSION,
            probes_sent: 0,
            findings: Vec::new(),
            check_coverage,
            skipped_checks: check_ids.iter().map(|id| format!("{id}: {reason}")).collect(),
            incomplete: false,
        });
    }

    let (form_parameters, json_fields) = if base.summary.method.eq_ignore_ascii_case("GET") {
        (None, None)
    } else if base.summary.method.eq_ignore_ascii_case("POST") && req.allow_state_changing {
        if let Some(fields) = form_parameter_names(&base.req_raw) {
            (Some(fields), None)
        } else if let Some(fields) = json_string_fields(&base.req_raw) {
            (None, Some(fields))
        } else {
            return Err("active POST scan requires a bounded URL-encoded form or JSON string field with one valid Content-Length and no transfer/content encoding".into());
        }
    } else {
        return Err("active scan supports GET, or recorded POST form/JSON values with explicit allow_state_changing opt-in".into());
    };

    let use_tls = base.summary.scheme == "https";
    let mut probes_sent = 0usize;
    let mut findings = Vec::new();
    let mut check_coverage = Vec::new();
    let mut stop_reason: Option<String> = None;
    let baseline_body = response_body_text(&base.resp_raw);
    let baseline_sql_error = sql_error_signature(&baseline_body);
    let baseline_probe_header = has_probe_header(&base.resp_raw);

    // Parse query parameters to probe (or inject a synthetic test parameter if none present)
    let mut param_names: Vec<String> = if let Some(ref names) = form_parameters {
        names.clone()
    } else if let Some(ref fields) = json_fields {
        fields.iter().map(|field| format!("{}@{}", field.pointer, field.start)).collect()
    } else if base.summary.query.is_empty() {
        vec!["q".to_string()]
    } else {
        base.summary
            .query
            .split('&')
            .filter_map(|kv| kv.split_once('=').map(|(k, _)| k.to_string()))
            .filter(|k| !k.is_empty())
            .collect()
    };
    if param_names.is_empty() && form_parameters.is_none() && json_fields.is_none() {
        param_names.push("q".to_string());
    }
    let synthetic_query_input = form_parameters.is_none() && json_fields.is_none()
        && !base.summary.query.split('&').any(|part| part.split_once('=')
            .is_some_and(|(name, _)| !name.is_empty()));
    let mut totals = HashMap::<&str, usize>::new();
    for param in &param_names {
        *totals.entry(param.as_str()).or_default() += 1;
    }
    let mut seen = HashMap::<&str, usize>::new();
    let input_positions: Vec<_> = param_names.iter().map(|param| {
        let occurrence = seen.entry(param.as_str()).or_default();
        let position = *occurrence;
        *occurrence += 1;
        let label = if totals[param.as_str()] > 1 {
            format!("{param}#{}", position + 1)
        } else {
            param.clone()
        };
        (position, label)
    }).collect();

    let probes: &[(&str, &str, &str, &str, &str, &str)] = &[
        (
            "active.reflected_html_marker",
            "Unencoded HTML reflection detected",
            "high",
            "xss",
            "spdr_ref_\"'><probe>",
            "spdr_ref_\"'><probe>",
        ),
        (
            "active.sql_error_anomaly",
            "Database syntax error triggered by quote probe",
            "high",
            "sqli",
            "'\"`",
            "sql",
        ),
        (
            "active.header_injection_check",
            "CRLF header reflection / response splitting signal",
            "high",
            "header_injection",
            "spdr%0d%0aX-Spidertron-Probe:1",
            "x-spidertron-probe",
        ),
    ];

    'outer: for (field_index, param) in param_names.iter().take(MAX_BASIC_INSERTION_POINTS).enumerate() {
        for &(rule_id, title, severity, category, payload, indicator) in probes {
            if probes_sent >= max_probes {
                stop_reason = Some("request budget exhausted".into());
                break 'outer;
            }
            if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                stop_reason = Some("cancelled".into());
                break 'outer;
            }
            // Re-verify live project scope and acquire shared resource pool lease before EVERY probe!
            let lease = match crate::pools::global_pool_manager()
                .acquire_lease(
                    store.as_ref(),
                    &req.project_id,
                    None,
                    &base.summary.scheme,
                    &base.summary.host,
                    base.summary.port,
                    &base.summary.path,
                    true,
                )
                .await
            {
                Ok(l) => l,
                Err(reason) => {
                    stop_reason = Some(format!("resource pool denied request: {reason}"));
                    break 'outer;
                }
            };
            if let Some(gate) = rate_gate {
                if let Some(flag) = cancelled {
                    tokio::select! {
                        _ = gate.wait() => {},
                        _ = async {
                            while !flag.load(Ordering::SeqCst) {
                                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            }
                        } => {
                            stop_reason = Some("cancelled during rate wait".into());
                            break 'outer;
                        },
                    }
                } else {
                    gate.wait().await;
                }
            }
            if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                stop_reason = Some("cancelled".into());
                break 'outer;
            }
            let live_rules = store.list_scope_rules(&req.project_id).map_err(|e| e.to_string())?;
            if !is_in_scope(
                &live_rules,
                &base.summary.scheme,
                &base.summary.host,
                base.summary.port,
                &base.summary.path,
                false,
            ) {
                stop_reason = Some("scope revoked".into());
                break 'outer;
            }

            let mutated_raw = if json_fields.is_some() {
                let json_payload = match rule_id {
                    "active.reflected_html_marker" => "spdr_ref_\"'><probe>",
                    "active.sql_error_anomaly" => "'\"`",
                    "active.header_injection_check" => "spdr\r\nX-Spidertron-Probe:1",
                    _ => payload,
                };
                mutate_json_string(&base.req_raw, field_index, json_payload)
                    .ok_or_else(|| "recorded JSON POST changed during audit".to_string())?
            } else if form_parameters.is_some() {
                mutate_form_param_occurrence(&base.req_raw, param, input_positions[field_index].0, payload)
                    .ok_or_else(|| "recorded POST form changed during audit".to_string())?
            } else {
                mutate_query_param_occurrence(&base.req_raw, param,
                    input_positions[field_index].0, payload, synthetic_query_input)
                    .ok_or_else(|| "recorded GET query changed during audit".to_string())?
            };
            let outcome = send_raw_request(
                Arc::clone(&store),
                events.clone(),
                ReplayRequestParams {
                    project_id: req.project_id.clone(),
                    target_host: base.summary.host.clone(),
                    target_port: base.summary.port,
                    use_tls,
                    raw_request: mutated_raw,
                    auto_content_length: true,
                    source: TrafficSource::Scanner,
                    attribution: req.attribution.clone(),
                    parent_exchange_id: Some(base.summary.id.clone()),
                    run_passive: false,
                    connect_ip: None,
                    sni_override: None,
                    protocol: Default::default(),
                    raw_h2_headers: None,
                    session_id: None,
                    protected_fields: Vec::new(),
                },
            )
            .await;

            let insertion_point = if json_fields.is_some() { "json" }
                else if form_parameters.is_some() { "form" } else { "query" };
            let mut coverage = ActiveCheckCoverage::new(
                rule_id, &base.summary.id,
                &format!("{insertion_point}:{}", input_positions[field_index].1));
            coverage.probe_exchange_ids.push(outcome.exchange.id.clone());

            let mut pool_paused = false;
            if let Some(ref l) = lease {
                let timed_out = outcome.exchange.failure_stage.contains("timeout")
                    || outcome.error_text.to_ascii_lowercase().contains("timeout");
                if matches!(
                    crate::pools::global_pool_manager().record_outcome(
                        store.as_ref(),
                        &req.project_id,
                        &l.pool_id,
                        outcome.exchange.status_code,
                        timed_out,
                    ),
                    crate::pools::PoolOutcomeAction::PauseJob(_)
                ) {
                    pool_paused = true;
                }
            }
            probes_sent += 1;

            if pool_paused {
                coverage.status = CheckCoverageStatus::Incomplete;
                coverage.reason = Some("resource pool paused after probe".into());
                check_coverage.push(coverage);
                stop_reason = Some("resource pool paused".into());
                break 'outer;
            }

            if outcome.raw_response.is_empty() {
                coverage.status = CheckCoverageStatus::Error;
                coverage.reason = Some(if outcome.error_text.is_empty() {
                    "probe returned no response".into()
                } else { outcome.error_text.clone() });
                check_coverage.push(coverage);
                continue;
            }
            coverage.status = CheckCoverageStatus::Completed;
            let response_body = response_body_text(&outcome.raw_response);
            let observed_signal = match rule_id {
                "active.reflected_html_marker" => {
                    (is_html_response(&outcome.raw_response)
                        && response_body.contains(indicator)
                        && !baseline_body.contains(indicator))
                        .then_some(indicator)
                }
                "active.sql_error_anomaly" => {
                    sql_error_signature(&response_body).filter(|_| baseline_sql_error.is_none())
                }
                "active.header_injection_check" => {
                    (has_probe_header(&outcome.raw_response) && !baseline_probe_header)
                        .then_some("X-Spidertron-Probe response header")
                }
                _ => None,
            };

            if let Some(observed_signal) = observed_signal {
                let rec = FindingRecord {
                    id: new_id(),
                    project_id: req.project_id.clone(),
                    exchange_id: Some(outcome.exchange.id.clone()),
                    rule_id: rule_id.into(),
                    title: title.into(),
                    severity: severity.into(),
                    category: category.into(),
                    confidence: "medium".into(),
                    description: format!(
                        "A probe on parameter `{}` produced a new `{rule_id}` response signal against {}:{}{}. This is a lead requiring manual confirmation.",
                        input_positions[field_index].1,
                        base.summary.host, base.summary.port, base.summary.path
                    ),
                    evidence: format!(
                        "Probe exchange #{} ({}) showed `{observed_signal}`; baseline exchange #{} ({}) did not show the same signal",
                        outcome.exchange.sequence_num, outcome.exchange.id,
                        base.summary.sequence_num, base.summary.id
                    ),
                    remediation: "Validate, contextually encode, or parameterize untrusted input before rendering or executing queries.".into(),
                    status: "open".into(),
                    actor_name: req.attribution.actor_name.clone(),
                    actor_kind: req.attribution.actor_kind.clone(),
                    task_id: req.attribution.task_id.clone(),
                    created_at_ms: now_ms(),
                };
                if let Ok(saved) = store.insert_finding(&rec) {
                    let _ = events.send(NodeEvent::FindingRecorded(saved.clone()));
                    coverage.finding_ids.push(saved.id.clone());
                    findings.push(saved);
                } else {
                    coverage.status = CheckCoverageStatus::Error;
                    coverage.reason = Some("finding could not be persisted".into());
                }
            }
            check_coverage.push(coverage);
        }
    }

    let attempted = check_coverage.len();
    for (field_index, rule_id) in (0..param_names.len().min(MAX_BASIC_INSERTION_POINTS))
        .flat_map(|field_index| probes.iter().map(move |probe| (field_index, probe.0)))
        .skip(attempted) {
        let insertion_point = if json_fields.is_some() { "json" }
            else if form_parameters.is_some() { "form" } else { "query" };
        let mut coverage = ActiveCheckCoverage::new(
            rule_id, &base.summary.id,
            &format!("{insertion_point}:{}", input_positions[field_index].1));
        coverage.reason = Some(stop_reason.clone().unwrap_or_else(|| "not executed".into()));
        check_coverage.push(coverage);
    }
    let incomplete = check_coverage.iter().any(|coverage|
        coverage.status != CheckCoverageStatus::Completed);
    Ok(ActiveScanSummary {
        check_registry_version: ACTIVE_CHECK_REGISTRY_VERSION,
        probes_sent,
        findings,
        check_coverage,
        skipped_checks: stop_reason.map(|reason|
            vec![format!("active.baseline_probes: {reason} interrupted remaining parameters")])
            .unwrap_or_default(),
        incomplete,
    })
}

fn response_body_text(raw: &[u8]) -> String {
    let Ok(parsed) = parse_raw_response(raw) else {
        return String::new();
    };
    let Some((_, body_offset, _)) = find_header_end(raw) else {
        return String::new();
    };
    let body = decoded_body_view(raw, &parsed.headers, body_offset);
    String::from_utf8_lossy(&body[..body.len().min(512 * 1024)]).into_owned()
}

pub(crate) fn bounded_text_body(raw: &[u8]) -> Option<String> {
    let parsed = parse_raw_response(raw).ok()?;
    let (_, offset, _) = find_header_end(raw)?;
    let view = decoded_body_view_bounded(raw, &parsed.headers, offset, 512 * 1024);
    if view.truncated || view.error.is_some() { return None; }
    String::from_utf8(view.bytes).ok()
}

pub(crate) fn sql_error_signature(body: &str) -> Option<&'static str> {
    let lower = body.to_ascii_lowercase();
    if lower.contains("sqlstate") {
        Some("SQLSTATE")
    } else if lower.contains("sqlite_error") {
        Some("SQLITE_ERROR")
    } else if lower.contains("you have an error in your sql") {
        Some("MySQL syntax error")
    } else if lower.contains("sql syntax error")
        || lower.contains("database syntax error")
        || (lower.contains("odbc") && lower.contains("syntax error"))
    {
        Some("database syntax error")
    } else {
        None
    }
}

fn has_probe_header(raw: &[u8]) -> bool {
    parse_raw_response(raw)
        .map(|response| {
            response
                .headers
                .iter()
                .any(|header| header.name.eq_ignore_ascii_case("x-spidertron-probe"))
        })
        .unwrap_or(false)
}

fn is_html_response(raw: &[u8]) -> bool {
    parse_raw_response(raw)
        .ok()
        .and_then(|response| header_value(&response.headers, "content-type").map(str::to_string))
        .is_some_and(|value| {
            let content_type = value.to_ascii_lowercase();
            content_type.contains("text/html") || content_type.contains("application/xhtml+xml")
        })
}

pub(crate) fn mutate_query_param(raw: &[u8], param: &str, value: &str) -> Vec<u8> {
    mutate_query_param_occurrence(raw, param, 0, value, true).unwrap_or_else(|| raw.to_vec())
}

pub(crate) fn mutate_query_param_occurrence(
    raw: &[u8], param: &str, occurrence: usize, value: &str, append_if_absent: bool,
) -> Option<Vec<u8>> {
    // Locate only the request target; every other original byte (including
    // duplicate, non-UTF8, and unusually cased headers) remains untouched.
    let line_end = raw.iter().position(|&byte| byte == b'\n')?;
    let line = &raw[..line_end];
    let method_end = line.iter().position(|&byte| byte == b' ')?;
    let target_start = method_end + 1;
    let target_len = line[target_start..].iter().position(|&byte| byte == b' ')?;
    let target_end = target_start + target_len;
    let target = &raw[target_start..target_end];
    let mut new_target = Vec::with_capacity(target.len() + value.len() + param.len() + 2);
    if let Some(query_start) = target.iter().position(|&byte| byte == b'?') {
        new_target.extend_from_slice(&target[..=query_start]);
        let mut replaced = false;
        let mut seen = 0usize;
        for (index, part) in target[query_start + 1..].split(|&byte| byte == b'&').enumerate() {
            if index > 0 { new_target.push(b'&'); }
            if let Some(eq) = part.iter().position(|&byte| byte == b'=') {
                if &part[..eq] == param.as_bytes() {
                    if seen == occurrence {
                        new_target.extend_from_slice(&part[..=eq]);
                        new_target.extend_from_slice(value.as_bytes());
                        replaced = true;
                        seen += 1;
                        continue;
                    }
                    seen += 1;
                }
            }
            new_target.extend_from_slice(part);
        }
        if !replaced {
            if !append_if_absent || occurrence != 0 { return None; }
            if !new_target.ends_with(b"?") && !new_target.ends_with(b"&") { new_target.push(b'&'); }
            new_target.extend_from_slice(param.as_bytes());
            new_target.push(b'=');
            new_target.extend_from_slice(value.as_bytes());
        }
    } else {
        if !append_if_absent || occurrence != 0 { return None; }
        new_target.extend_from_slice(target);
        new_target.push(b'?');
        new_target.extend_from_slice(param.as_bytes());
        new_target.push(b'=');
        new_target.extend_from_slice(value.as_bytes());
    }
    let mut out = Vec::with_capacity(raw.len() + new_target.len() - target.len());
    out.extend_from_slice(&raw[..target_start]);
    out.extend_from_slice(&new_target);
    out.extend_from_slice(&raw[target_end..]);
    Some(out)
}

const MAX_ACTIVE_FORM_BODY: usize = 32 * 1024;

/// Admit only forms whose body boundaries are unambiguous. Preserve the
/// original request bytes; Replay updates Content-Length after mutation.
pub(crate) fn form_parameter_names(raw: &[u8]) -> Option<Vec<String>> {
    let request = parse_raw_request(raw).ok()?;
    if !request.method.eq_ignore_ascii_case("POST") { return None; }
    let content_types: Vec<_> = request.headers.iter()
        .filter(|header| header.name.eq_ignore_ascii_case("content-type"))
        .collect();
    if content_types.len() != 1 || !content_types[0].value.split(';').next()?.trim()
        .eq_ignore_ascii_case("application/x-www-form-urlencoded") { return None; }
    if request.headers.iter().any(|header|
        header.name.eq_ignore_ascii_case("transfer-encoding")
            || header.name.eq_ignore_ascii_case("content-encoding")) { return None; }
    let lengths: Vec<_> = request.headers.iter()
        .filter(|header| header.name.eq_ignore_ascii_case("content-length"))
        .collect();
    if lengths.len() != 1 { return None; }
    let (_, offset, _) = find_header_end(raw)?;
    let body = raw.get(offset..)?;
    if body.is_empty() || body.len() > MAX_ACTIVE_FORM_BODY
        || lengths[0].value.trim().parse::<usize>().ok()? != body.len() { return None; }
    let mut names = Vec::new();
    for part in body.split(|byte| *byte == b'&') {
        let eq = part.iter().position(|byte| *byte == b'=')?;
        let name = &part[..eq];
        if name.is_empty() || !name.iter().all(|byte|
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'[' | b']')) {
            return None;
        }
        let name = std::str::from_utf8(name).ok()?;
        names.push(name.to_string());
    }
    (!names.is_empty()).then_some(names)
}

pub(crate) fn mutate_form_param(raw: &[u8], param: &str, value: &str) -> Option<Vec<u8>> {
    mutate_form_param_occurrence(raw, param, 0, value)
}

pub(crate) fn mutate_form_param_occurrence(raw: &[u8], param: &str, occurrence: usize, value: &str) -> Option<Vec<u8>> {
    if form_parameter_names(raw)?.iter().filter(|name| *name == param).count() <= occurrence {
        return None;
    }
    let (_, offset, _) = find_header_end(raw)?;
    let body = &raw[offset..];
    let mut rebuilt = Vec::with_capacity(raw.len() + value.len());
    rebuilt.extend_from_slice(&raw[..offset]);
    let mut replaced = false;
    let mut seen = 0usize;
    for (index, part) in body.split(|byte| *byte == b'&').enumerate() {
        if index > 0 { rebuilt.push(b'&'); }
        if !replaced {
            if let Some(eq) = part.iter().position(|byte| *byte == b'=') {
                if &part[..eq] == param.as_bytes() {
                    if seen == occurrence {
                        rebuilt.extend_from_slice(&part[..=eq]);
                        rebuilt.extend_from_slice(value.as_bytes());
                        replaced = true;
                        continue;
                    }
                    seen += 1;
                }
            }
        }
        rebuilt.extend_from_slice(part);
    }
    replaced.then_some(rebuilt)
}

#[cfg(test)]
mod tests {
    use super::{authenticated_shared_cache_directive, cookie_has_flag, csp_allows_arbitrary_inline_scripts, rejected_cookie_attributes, mixed_content_tag, effective_nosniff, x_frame_options_block_cross_origin, exposed_actuator_env_value, exposed_apache_server_status, exposed_prometheus_metrics, exposed_appsettings_credentials, exposed_dotenv, exposed_git_config, exposed_git_head, exposed_git_index, exposed_htpasswd, exposed_phpinfo_html, exposed_source_map, exposed_sqlite_database, exposed_web_config, frame_ancestors_allow_wildcard, hsts_max_age, unsafe_referrer_policy, form_parameter_names, mutate_form_param, mutate_form_param_occurrence,
        mutate_query_param, mutate_query_param_occurrence};

    #[test]
    fn plaintext_password_check_requires_an_html_password_control() {
        for html in [
            "<input title='1 > 0' TYPE='pass&#119;ord'>",
            "<input type=PASSWORD type=text>",
            "<svg><foreignObject><input type=password></foreignObject></svg>",
        ] {
            assert!(super::has_html_password_input(html), "{html}");
        }
        for html in [
            "<input type=text type=password>", "<input data-type=password>",
            "<!-- <input type=password> -->", "<template><input type=password></template>",
            "<textarea><input type=password></textarea>", "<svg><input type='password'/></svg>",
            "<noscript><input type=password></noscript>",
        ] {
            assert!(!super::has_html_password_input(html), "{html}");
        }
    }

    #[test]
    fn passive_body_distinguishes_decoding_fallback_from_a_verified_prefix() {
        use super::BodyInspection::*;
        for (headers, content, truncated, state, expected) in [
            ("", "abcdef", false, PrefixOnly, "abc"),
            ("", "ab", true, PrefixOnly, "ab"),
            ("", "", false, Empty, ""),
            ("Content-Encoding: identity\r\n", "ab", false, Complete, "ab"),
            ("Content-Encoding: gzip\r\n", "bad gzip", false, DecodeFailed, ""),
            ("Transfer-Encoding: chunked\r\n", "bad chunk", false, DecodeFailed, ""),
            ("Transfer-Encoding: chunked\r\n", "4\r\ntest\r\n0\r\n\r\n", false, PrefixOnly, "tes"),
            ("Content-Encoding: gzip, br\r\n", "bytes", false, UnsupportedEncoding, ""),
            ("Content-Encoding: gzip\r\nContent-Encoding: br\r\n", "bytes", false, UnsupportedEncoding, ""),
        ] {
            let raw = format!("HTTP/1.1 200 OK\r\n{headers}\r\n{content}").into_bytes();
            let response = spidertron_core::http::parse_raw_response(&raw).unwrap();
            let (actual, body) = super::decode_passive_body(&raw, &response.headers, response.body_offset, truncated, 3);
            assert_eq!((actual, body.as_slice()), (state, expected.as_bytes()), "{headers:?}");
        }
    }

    #[test]
    fn passive_response_coverage_retains_recent_exchange_samples_and_legacy_rows() {
        let legacy = serde_json::json!({"check_id":"passive.security_headers",
            "responses_inspected":2,"findings_created":1});
        let old: super::PassiveCheckCoverage = serde_json::from_value(legacy).unwrap();
        assert!(old.recent_responses.is_empty());
        assert!(serde_json::to_value(&old).unwrap().get("header_check_totals").is_none());
        assert_eq!(old.signals_detected, None);
        assert!(serde_json::to_value(&old).unwrap().get("signals_detected").is_none());
        assert_eq!(old.responses_omitted, 0);
        let previous_sample = serde_json::json!({"exchange_id": "saved", "signals_detected": 0,
            "findings_created": 0, "findings_suppressed": 0, "storage_errors": 0});
        let restored: super::PassiveResponseCoverage = serde_json::from_value(previous_sample.clone()).unwrap();
        assert!(restored.page_header_checks.is_none());
        assert!(restored.enforced_csp_checks.is_none());
        assert_eq!(serde_json::to_value(restored).unwrap(), previous_sample);

        let mut row = super::PassiveCheckCoverage::new("passive.security_headers");
        for index in 0..130 {
            row.record_response(super::PassiveResponseCoverage {
                body_inspection: Some(if index == 0 { super::BodyInspection::DecodeFailed } else { super::BodyInspection::Complete }),
                exchange_id: format!("ex-{index}"),
                signals_detected: u32::from(matches!(index, 0 | 128 | 129)),
                findings_created: u32::from(index == 0),
                findings_suppressed: u32::from(index == 129),
                storage_errors: u32::from(index == 128),
                page_header_checks: Some(super::PageHeaderChecks {
                    missing_csp: match index { 0 => Some(true), 1 => None, _ => Some(false) },
                    ..Default::default()
                }),
                report_only_csp_present: None,
                enforced_csp_checks: Some(Default::default()),
            });
        }
        assert_eq!(row.header_check_totals.as_ref().unwrap()["missing_csp"],
            super::HeaderCheckTotals { signal: 1, no_signal: 128, not_applicable: 1 });
        assert_eq!(row.responses_inspected, 130);
        assert_eq!(row.bodies_incomplete, Some(1));
        let report = row.report_body_coverage().unwrap();
        assert_eq!(report.reasons.decode_failed, 1);
        assert_eq!(report.reason_unavailable, 0);
        let mut older = row.clone();
        older.incomplete_body_reasons = None;
        let report = older.report_body_coverage().unwrap();
        assert_eq!(report.reasons.decode_failed, 0);
        assert_eq!(report.reason_unavailable, 1);
        older.recent_responses[0].body_inspection = Some(super::BodyInspection::UnsupportedEncoding);
        let report = older.report_body_coverage().unwrap();
        assert_eq!(report.reasons.unsupported_encoding, 1);
        assert_eq!(report.reason_unavailable, 0);
        assert!(old.report_body_coverage().is_none());
        assert_eq!(row.signals_detected, Some(3));
        assert_eq!(row.findings_created, 1);
        assert_eq!(row.findings_suppressed, Some(1));
        assert_eq!(row.storage_errors, Some(1));
        assert_eq!(row.responses_omitted, 2);
        assert_eq!(row.recent_responses.len(), 128);
        assert_eq!(row.recent_responses.first().unwrap().exchange_id, "ex-2");
        assert_eq!(row.recent_responses.last().unwrap().exchange_id, "ex-129");
    }

    #[test]
    fn exported_passive_body_reasons_include_prefixes_and_leave_empty_bodies_complete() {
        use super::BodyInspection::{Complete, DecodeFailed, Empty, PrefixOnly, UnsupportedEncoding};
        let mut row = super::PassiveCheckCoverage::new("passive.security_headers");
        for outcome in [Empty, PrefixOnly, Complete, UnsupportedEncoding, DecodeFailed, PrefixOnly] {
            row.record_response(super::PassiveResponseCoverage {
                body_inspection: Some(outcome), ..Default::default()
            });
        }
        let exported = row.report_body_coverage().unwrap();
        assert_eq!(exported.responses_inspected, 6);
        assert_eq!(exported.bodies_incomplete, 4);
        assert_eq!(exported.reasons, super::IncompleteBodyReasons {
            prefix_only: 2, decode_failed: 1, unsupported_encoding: 1,
        });
        assert_eq!(exported.reason_unavailable, 0);
    }

    #[test]
    fn prometheus_metrics_require_typed_families_with_samples() {
        let report = "# HELP process_cpu_seconds_total Total CPU time.\n# TYPE process_cpu_seconds_total counter\nprocess_cpu_seconds_total 1.25\n# TYPE http_requests gauge\nhttp_requests{code=\"200\",path=\"/a b\"} 7 1700000000000\n# TYPE latency histogram\nlatency_bucket{le=\"+Inf\"} 3\nlatency_sum 0.5\nlatency_count 3\n";
        assert!(exposed_prometheus_metrics(report));
        // Two families are not enough, and declarations without samples do not count.
        assert!(!exposed_prometheus_metrics("# TYPE a counter\na 1\n# TYPE b gauge\nb 2\n"));
        assert!(!exposed_prometheus_metrics("# TYPE a counter\n# TYPE b gauge\n# TYPE c gauge\n"));
        // Prose, HTML and non-numeric samples are rejected.
        assert!(!exposed_prometheus_metrics(&format!("{report}<html>not metrics</html>\n")));
        assert!(!exposed_prometheus_metrics(&report.replace("process_cpu_seconds_total 1.25", "process_cpu_seconds_total many")));
        assert!(!exposed_prometheus_metrics(&report.replace("# TYPE latency histogram", "# TYPE latency chart")));
        assert!(!exposed_prometheus_metrics(&format!("{}\n{report}", " ".repeat(2 * 1024 * 1024))));
    }

    #[test]
    fn apache_status_requires_complete_machine_report() {
        let report = "localhost\nServerVersion: Apache/2.4.59 (Unix)\nServerUptimeSeconds: 4321\nBusyWorkers: 1\nIdleWorkers: 3\nScoreboard: _W__\n";
        assert!(exposed_apache_server_status(report));
        assert!(!exposed_apache_server_status(&report.replace("Scoreboard: _W__\n", "")));
        assert!(!exposed_apache_server_status(&report.replace("BusyWorkers: 1", "BusyWorkers: many")));
        assert!(!exposed_apache_server_status(&report.replace("ServerVersion: Apache/2.4.59 (Unix)", "ServerVersion: Demo/1.0")));
        assert!(!exposed_apache_server_status(&format!("{report}BusyWorkers: 1\n")));
        assert!(!exposed_apache_server_status(&format!("{}\n{report}", " ".repeat(64 * 1024))));
    }

    #[test]
    fn referrer_policy_uses_last_recognized_token_across_fields() {
        assert!(unsafe_referrer_policy(&["strict-origin, unsafe-url"]));
        assert!(unsafe_referrer_policy(&["no-referrer", "UnSaFe-UrL, future-policy"]));
        assert!(!unsafe_referrer_policy(&["unsafe-url", "strict-origin-when-cross-origin"]));
        assert!(!unsafe_referrer_policy(&["unsafe-urlish", "unknown"]));
        assert!(!unsafe_referrer_policy(&["\"unsafe-url\""]));
        assert!(!unsafe_referrer_policy(&[]));
    }

    #[test]
    fn stylesheet_mixed_content_requires_real_rel_and_http_href() {
        assert_eq!(mixed_content_tag("<link rel='stylesheet' href='http://cdn.invalid/a.css'>"), Some("stylesheet href"));
        assert_eq!(mixed_content_tag("<LINK HREF=http://cdn.invalid/a.css REL='alternate STYLESHEET'>"), Some("stylesheet href"));
        assert_eq!(mixed_content_tag("<link rel='stylesheet' href='https://cdn.invalid/a.css'>"), None);
        assert_eq!(mixed_content_tag("<link rel='alternate' href='http://cdn.invalid/a.css'>"), None);
        assert_eq!(mixed_content_tag("<link data-rel='stylesheet' href='http://cdn.invalid/a.css'>"), None);
    }

    #[test]
    fn active_mixed_content_requires_real_tag_attributes_and_ignores_comments() {
        assert_eq!(mixed_content_tag("<script src=http://cdn.invalid/a.js?token=synthetic-secret>"), Some("script src"));
        assert_eq!(mixed_content_tag("<IFRAME SRC='HTTP://cdn.invalid/frame'>"), Some("iframe src"));
        assert_eq!(mixed_content_tag("<form method=post action=http://cdn.invalid/login>"), Some("form action"));
        for html in [
            "<!-- <script src='http://cdn.invalid/hidden.js'> -->",
            "<script data-src='http://cdn.invalid/a.js'>",
            "<iframe data-src='http://cdn.invalid/frame'>",
            "<form data-action='http://cdn.invalid/login'>",
            "<script action='http://cdn.invalid/a.js'>",
            "<script src='https://cdn.invalid/a.js'>",
            "<script src='http://cdn.invalid/a.js' src='https://cdn.invalid/a.js'>",
            "<link rel='alternate' href='http://cdn.invalid/a.css'>",
        ] {
            assert_eq!(mixed_content_tag(html), None, "{html}");
        }
    }

    #[test]
    fn embedded_source_map_requires_valid_bounded_original_sources() {
        assert!(exposed_source_map(br#"{"version":3,"mappings":"AAAA","sources":["src/app.ts"],"sourcesContent":["export const value = 1;"]}"#));
        for body in [
            br#"{"version":3,"mappings":"AAAA","sources":["src/app.ts"]}"#.as_slice(),
            br#"{"version":3,"mappings":"AAAA","sources":["src/app.ts"],"sourcesContent":[null]}"#,
            br#"{"version":3,"mappings":"AAAA","sources":["src/app.ts"],"sourcesContent":[""]}"#,
            br#"{"version":3,"mappings":"AAAA","sources":["src/app.ts","src/other.ts"],"sourcesContent":["source"]}"#,
            br#"{"version":2,"mappings":"AAAA","sources":["src/app.ts"],"sourcesContent":["source"]}"#,
            br#"{"version":3,"sources":["src/app.ts"],"sourcesContent":["source"]}"#,
            b"<html>source map fallback</html>",
        ] {
            assert!(!exposed_source_map(body), "{}", String::from_utf8_lossy(body));
        }
        assert!(!exposed_source_map(&vec![b' '; 512 * 1024 + 1]));
    }

    #[test]
    fn passive_header_media_uses_type_and_subtype_without_parameters() {
        use super::{passive_response_media, PassiveResponseMedia::*};
        for (raw, expected) in [
            (" TeXt/HTML ; charset=utf-8", Html),
            ("application/problem+json", Json), ("TEXT/JSON", Json),
            ("text/javascript1.5", JavaScript), ("application/x-ecmascript", JavaScript),
            ("image/svg+xml", Other), ("application/jsonp", Other),
            ("application/notjavascript", Other), ("junk+json", Other),
            ("application/octet-stream; profile=application/json", Other),
        ] {
            assert!(passive_response_media(raw) == expected, "{raw}");
        }
    }

    #[test]
    fn empty_enforced_policy_requires_every_field_to_lack_directives() {
        use super::csp_has_only_empty_enforced_values as empty;
        assert!(empty(&[""]));
        assert!(empty(&[" ; ; ", "\t, "]));
        assert!(!empty(&[]));
        assert!(!empty(&["", "img-src 'none'"]));
        assert!(!empty(&["; script-src 'self', "]));
        assert!(!empty(&["unknown-directive"]));
    }

    #[test]
    fn cookie_acceptance_rules_follow_effective_attributes_without_leaking_values() {
        assert_eq!(rejected_cookie_attributes("sid=synthetic-secret; pArTiTiOnEd"), vec!["Partitioned without Secure"]);
        assert!(rejected_cookie_attributes("partitioned=synthetic-secret; Path=/").is_empty());
        assert!(rejected_cookie_attributes("sid=Partitioned; Path=/").is_empty());
        assert!(rejected_cookie_attributes("sid=synthetic-secret; Partitioned; sEcUrE").is_empty());
        assert_eq!(rejected_cookie_attributes("sid=synthetic-secret; SameSite=None"),
            vec!["SameSite=None without Secure"]);
        assert!(rejected_cookie_attributes("sid=synthetic-secret; SameSite=None; Secure").is_empty());
        assert!(rejected_cookie_attributes("sid=synthetic-secret; SameSite=None; SameSite=Lax").is_empty());
        assert_eq!(rejected_cookie_attributes("sid=synthetic-secret; SameSite=Lax; SameSite=None"),
            vec!["SameSite=None without Secure"]);
        assert_eq!(rejected_cookie_attributes("__secure-sid=synthetic-secret"),
            vec!["__Secure- prefix without Secure"]);
        assert!(rejected_cookie_attributes("__Host-sid=synthetic-secret; Secure; Path=/").is_empty());
        assert_eq!(rejected_cookie_attributes("__Host-sid=synthetic-secret; Secure; Path=/; Domain=example.invalid"),
            vec!["__Host- prefix with Domain"]);
        assert_eq!(rejected_cookie_attributes("__Host-sid=synthetic-secret; Secure; Path=/; Domain=example.invalid; Domain="),
            vec!["__Host- prefix with Domain"]);
        assert_eq!(rejected_cookie_attributes("__Host-sid=synthetic-secret; Secure; Path=/child"),
            vec!["__Host- prefix without Path=/"]);
        assert_eq!(rejected_cookie_attributes("__Http-auth=value; Path=/"),
            vec!["__Http- prefix without Secure", "__Http- prefix without HttpOnly"]);
        assert_eq!(rejected_cookie_attributes("__host-HTTP-auth=value; Domain=example.invalid"),
            vec!["__Host-Http- prefix without HttpOnly", "__Host- prefix without Secure",
                 "__Host- prefix without Path=/", "__Host- prefix with Domain"]);
        assert!(rejected_cookie_attributes("__HTTP-auth=value; secure; httponly").is_empty());
        assert!(rejected_cookie_attributes("__Host-Http-auth=value; Secure; HttpOnly; Path=/").is_empty());
        assert!(rejected_cookie_attributes("x__Http-auth=value; Secure").is_empty());
        assert!(rejected_cookie_attributes("malformed-cookie").is_empty());
    }

    #[test]
    fn authenticated_cache_policy_requires_exact_unblocked_shared_directive() {
        assert_eq!(authenticated_shared_cache_directive(&["public, max-age=60"]), Some("public"));
        assert_eq!(authenticated_shared_cache_directive(&["s-maxage=60"]), Some("s-maxage"));
        assert_eq!(authenticated_shared_cache_directive(&["s-maxage=\"60\""]), Some("s-maxage"));
        assert_eq!(authenticated_shared_cache_directive(&["public", "no-store"]), None);
        assert_eq!(authenticated_shared_cache_directive(&["s-maxage=60, private"]), None);
        assert_eq!(authenticated_shared_cache_directive(&["publicity=1, s-maxage=0"]), None);
        assert_eq!(authenticated_shared_cache_directive(&["extension=\"one, public, two\""]), None);
        assert_eq!(authenticated_shared_cache_directive(&["public, extension=\"one,no-store\""]), Some("public"));
        assert_eq!(authenticated_shared_cache_directive(&["s-maxage=invalid"]), None);
        assert_eq!(authenticated_shared_cache_directive(&["private=\"Set-Cookie\", public"]), Some("public"));
    }

    #[test]
    fn dotenv_requires_multiple_assignments_and_sensitive_key() {
        assert!(exposed_dotenv("APP_ENV=production\nSECRET_KEY=synthetic-only\n"));
        assert!(!exposed_dotenv("SECRET_KEY=synthetic-only\n"));
        assert!(!exposed_dotenv("APP_ENV=production\nAPP_DEBUG=false\n"));
        assert!(!exposed_dotenv("<html>\nSECRET_KEY=synthetic-only\nAPP_ENV=production\n"));
        assert!(!exposed_dotenv("APP_ENV=production\nSECRET_KEY=\n"));
    }

    #[test]
    fn htpasswd_requires_complete_recognizable_hash_records() {
        let apr1 = "operator:$apr1$syntheti$ICuiDqc5bfwMGemToZFi5/\n";
        assert!(exposed_htpasswd(apr1));
        assert!(exposed_htpasswd(&format!("operator:$2y$05${}\n", "A".repeat(53))));
        assert!(exposed_htpasswd(&format!("operator:{{SHA}}{}=\n", "A".repeat(27))));
        assert!(!exposed_htpasswd("<html>operator:$apr1$syntheti$ICuiDqc5bfwMGemToZFi5/</html>"));
        assert!(!exposed_htpasswd("operator:synthetic-plaintext-password\n"));
        assert!(!exposed_htpasswd("operator:$apr1$syntheti$ICuiDqc5bfwMGemToZFi5/\ninvalid line\n"));
        assert!(!exposed_htpasswd(&format!("operator:$2y$99${}\n", "A".repeat(53))));
        assert!(!exposed_htpasswd(&"A".repeat(64 * 1024 + 1)));
    }

    #[test]
    fn git_config_requires_core_repository_format_version() {
        assert!(exposed_git_config("[remote \"origin\"]\nurl = https://private.invalid/repo\n[core]\nrepositoryformatversion = 0\n"));
        assert!(!exposed_git_config("<html><body>SPA fallback for /.git/config</body></html>"));
        assert!(!exposed_git_config("[remote \"origin\"]\nrepositoryformatversion = 0\n"));
        assert!(!exposed_git_config("[core]\nrepositoryformatversion = not-a-version\n"));
    }

    #[test]
    fn git_index_requires_valid_header_and_checksum() {
        use base64::Engine;
        use sha1::{Digest, Sha1};
        use sha2::Sha256;
        let mut index = base64::engine::general_purpose::STANDARD.decode(
            "RElSQwAAAAIAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACBpAAAAAAAAAAAAAAAAAEBAQEBAQEBAQEBAQEBAQEBAQEBAAFhAONZmTQpKRZCB6gE21iPPHGbNT2b"
        ).unwrap();
        assert!(exposed_git_index(&index));
        let mut sha256_index = index[..index.len() - 20].to_vec();
        let sha256_hash = Sha256::digest(&sha256_index);
        sha256_index.extend_from_slice(&sha256_hash);
        assert!(exposed_git_index(&sha256_index));
        let mut invalid_mode = index.clone();
        invalid_mode[36..40].fill(0);
        let payload_end = invalid_mode.len() - 20;
        let invalid_hash = Sha1::digest(&invalid_mode[..payload_end]);
        invalid_mode[payload_end..].copy_from_slice(&invalid_hash);
        assert!(!exposed_git_index(&invalid_mode));
        index[40] ^= 1;
        assert!(!exposed_git_index(&index));
        index[40] ^= 1;
        index[7] = 5;
        let hash = Sha1::digest(&index[..index.len() - 20]);
        let start = index.len() - 20;
        index[start..].copy_from_slice(&hash);
        assert!(!exposed_git_index(&index));
        assert!(!exposed_git_index(b"<html>DIRC fake Git index</html>"));
        assert!(!exposed_git_index(&vec![0; 512 * 1024 + 1]));
    }

    #[test]
    fn sqlite_database_requires_complete_pages_and_header() {
        let path = std::env::temp_dir().join(format!("spidertron-sqlite-fixture-{}.db", spidertron_core::attribution::new_id()));
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE sample (value TEXT); INSERT INTO sample VALUES ('synthetic-only');").unwrap();
        drop(db);
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(exposed_sqlite_database(&bytes));
        let mut invalid = bytes.clone();
        invalid[21] = 63;
        assert!(!exposed_sqlite_database(&invalid));
        let mut invalid = bytes.clone();
        invalid[100] = 0;
        assert!(!exposed_sqlite_database(&invalid));
        assert!(!exposed_sqlite_database(&bytes[..bytes.len() - 1]));
        assert!(!exposed_sqlite_database(b"<html>SQLite format 3</html>"));
    }

    #[test]
    fn web_config_requires_structured_configuration_document() {
        assert!(exposed_web_config("<?xml version=\"1.0\"?><configuration><connectionStrings><add name=\"db\" connectionString=\"synthetic-canary\" /></connectionStrings></configuration>"));
        assert!(exposed_web_config("<configuration><system.webServer><handlers /></system.webServer></configuration>"));
        assert!(!exposed_web_config("<html><body><configuration><appSettings /></configuration></body></html>"));
        assert!(!exposed_web_config("<configuration><connectionStringsFake /></configuration>"));
        assert!(!exposed_web_config("<configuration><unknown /></configuration>"));
        assert!(!exposed_web_config("<configuration><!-- <appSettings /> --></configuration>"));
        assert!(!exposed_web_config("<configuration><![CDATA[<appSettings />]]></configuration>"));
        assert!(!exposed_web_config("<!DOCTYPE x><configuration><appSettings /></configuration>"));
        assert!(!exposed_web_config("<configuration><appSettings />"));
    }

    #[test]
    fn appsettings_requires_connection_password_not_public_json() {
        assert!(exposed_appsettings_credentials(r#"{"ConnectionStrings":{"Main":"Server=db;User ID=synthetic;Password=synthetic-canary"}}"#));
        assert!(exposed_appsettings_credentials(r#"{"connectionstrings":{"Main":"Server=db;Pwd=synthetic-canary;"}}"#));
        assert!(!exposed_appsettings_credentials(r#"{"Logging":{"LogLevel":"Information"}}"#));
        assert!(!exposed_appsettings_credentials(r#"{"ConnectionStrings":{"Main":"Server=db;Integrated Security=true"}}"#));
        assert!(!exposed_appsettings_credentials(r#"{"ConnectionStrings":{"Main":"Server=db;Password= ;"}}"#));
        assert!(!exposed_appsettings_credentials("<html>ConnectionStrings Password=synthetic-canary</html>"));
    }

    #[test]
    fn actuator_env_requires_unmasked_sensitive_property_value() {
        let report = r#"{"activeProfiles":[],"defaultProfiles":["default"],"propertySources":[{"name":"systemEnvironment","properties":{"SPRING_DATASOURCE_PASSWORD":{"value":"synthetic-actuator-canary"}}}]}"#;
        assert!(exposed_actuator_env_value(report));
        assert!(!exposed_actuator_env_value(&report.replace("synthetic-actuator-canary", "******")));
        assert!(!exposed_actuator_env_value(&report.replace("SPRING_DATASOURCE_PASSWORD", "SPRING_APPLICATION_NAME")));
        assert!(!exposed_actuator_env_value(&report.replace("\"propertySources\"", "\"otherSources\"")));
        assert!(!exposed_actuator_env_value(&report.replace("\"systemEnvironment\"", "null")));
        assert!(!exposed_actuator_env_value("<html>SPRING_DATASOURCE_PASSWORD: synthetic-actuator-canary</html>"));
        assert!(!exposed_actuator_env_value(&" ".repeat(256 * 1024 + 1)));
    }

    #[test]
    fn phpinfo_requires_runtime_heading_and_configuration_table() {
        let page = r#"<!DOCTYPE html><html><head><title>phpinfo()</title></head><body><h1 class="p">PHP Version 8.3.12</h1><table><tr><td class="e">System</td><td class="v">synthetic-private-host</td></tr></table></body></html>"#;
        assert!(exposed_phpinfo_html(page));
        assert!(!exposed_phpinfo_html("<html><title>phpinfo()</title><h1>PHP Version 8.3.12</h1></html>"));
        assert!(!exposed_phpinfo_html("<html><body>Documentation for phpinfo() and PHP Version 8.3.12</body></html>"));
        assert!(!exposed_phpinfo_html("<html><title>Sign in</title><h1>PHP Version 8.3.12</h1><td class='e'>System</td></html>"));
        assert!(!exposed_phpinfo_html(&" ".repeat(512 * 1024 + 1)));
    }

    #[test]
    fn csp_inline_script_lead_requires_every_enforced_policy_to_allow_it() {
        assert!(csp_allows_arbitrary_inline_scripts(&["default-src 'self'; script-src 'unsafe-inline' https:"]));
        assert!(csp_allows_arbitrary_inline_scripts(&["default-src 'unsafe-inline'", "script-src-elem 'unsafe-inline'"]));
        assert!(csp_allows_arbitrary_inline_scripts(&["img-src 'self', script-src 'unsafe-inline'"]));
        assert!(csp_allows_arbitrary_inline_scripts(&["sandbox allow-scripts; sandbox", "script-src 'unsafe-inline'"]));
        for policies in [
            vec![],
            vec!["img-src 'self'", "sandbox allow-scripts"],
            vec!["script-src 'unsafe-inline'; sandbox"],
            vec!["script-src 'unsafe-inline', sandbox; sandbox allow-scripts"],
            vec!["script-src 'self'"],
            vec!["script-src 'unsafe-inline' 'nonce-synthetic'"],
            vec!["script-src 'unsafe-inline' 'sha256-synthetic'"],
            vec!["script-src 'unsafe-inline' 'strict-dynamic'"],
            vec!["script-src 'unsafe-inline'; script-src-elem 'self'"],
            vec!["script-src 'unsafe-inline'", "script-src 'self'"],
            vec!["report-uri https://example.invalid/unsafe-inline"],
            vec!["script-src 'unsafe-inline', script-src 'self'"],
        ] {
            assert!(!csp_allows_arbitrary_inline_scripts(&policies), "{policies:?}");
        }
    }

    #[test]
    fn git_head_requires_single_symbolic_branch_reference() {
        assert!(exposed_git_head("ref: refs/heads/main\n"));
        assert!(exposed_git_head("ref: refs/heads/release/v1.2\r\n"));
        assert!(!exposed_git_head("<html>ref: refs/heads/main</html>"));
        assert!(!exposed_git_head("ref: refs/heads/main\nextra"));
        assert!(!exposed_git_head("ref: refs/heads/../config"));
        assert!(!exposed_git_head("ref: refs/remotes/origin/main"));
    }

    #[test]
    fn frame_ancestors_wildcard_respects_policy_boundaries() {
        for policy in ["report-uri https://example.invalid/frame-ancestors", "frame-ancestors-extra *"] {
            assert_eq!(frame_ancestors_allow_wildcard(&[policy]), None);
        }
        for policy in ["default-src 'self'; frame-ancestors 'none'", "frame-ancestors",
            "frame-ancestors 'self' https://partner.example", "frame-ancestors 'unsafe-inline'",
            "frame-ancestors *; frame-ancestors 'none', frame-ancestors 'self'"] {
            assert_eq!(frame_ancestors_allow_wildcard(&[policy]), Some(false), "{policy}");
        }
        assert_eq!(frame_ancestors_allow_wildcard(&["frAme-ANCESTORS 'self' *; frame-ancestors 'none'", "img-src 'none'"]), Some(true));
        assert_eq!(frame_ancestors_allow_wildcard(&["frame-ancestors 'self'", "frame-ancestors *"]), Some(false));
    }

    #[test]
    fn x_frame_options_evaluates_combined_header_values() {
        for value in ["DENY", " sameorigin ", "DENY, deny", "DENY, SAMEORIGIN", "junk, deny",
            "ALLOWALL, invalid", r#""a,b", SAMEORIGIN"#] {
            assert!(x_frame_options_block_cross_origin(value), "{value}");
        }
        for value in ["", "ALLOW-FROM https://example.com", "not-deny", "allowall, ALLOWALL",
            "invalid, other", r#""junk, DENY, more""#, r#""quoted\"value, DENY, still quoted""#] {
            assert!(!x_frame_options_block_cross_origin(value), "{value}");
        }
    }

    #[test]
    fn nosniff_requires_first_exact_case_insensitive_value() {
        assert!(effective_nosniff("nosniff"));
        assert!(effective_nosniff(" NoSnIfF , legacy"));
        assert!(!effective_nosniff("not-nosniff"));
        assert!(!effective_nosniff("legacy, nosniff"));
        assert!(!effective_nosniff("nosniff=1"));
    }

    #[test]
    fn hsts_zero_age_requires_one_valid_max_age_directive() {
        assert_eq!(hsts_max_age("max-age=0; includeSubDomains"), Some(0));
        assert_eq!(hsts_max_age("MAX-AGE = \"0\""), Some(0));
        assert_eq!(hsts_max_age("max-age=31536000; includeSubDomains"), Some(31_536_000));
        assert_eq!(hsts_max_age("max-age=0; max-age=31536000"), None);
        assert_eq!(hsts_max_age("max-age=0extra"), None);
        assert_eq!(hsts_max_age("includeSubDomains"), None);
    }

    #[test]
    fn cookie_flags_require_exact_attributes_after_the_value() {
        assert!(!cookie_has_flag("sid=notsecure-httponly; Path=/secure", "Secure"));
        assert!(!cookie_has_flag("sid=notsecure-httponly; Path=/httponly", "HttpOnly"));
        assert!(cookie_has_flag("sid=value; Secure=0; HttpOnly=0", "Secure"));
        assert!(cookie_has_flag("sid=value; Secure=0; HttpOnly=0", "HttpOnly"));
        assert!(cookie_has_flag("sid=value; Path=/; secure; HTTPONLY", "Secure"));
        assert!(cookie_has_flag("sid=value; Path=/; secure; HTTPONLY", "HttpOnly"));
    }

    #[test]
    fn query_mutation_preserves_every_non_target_wire_byte() {
        let raw = b"GET /search?q=old&z=1 HTTP/1.1\r\nHoSt: test.local\r\nX-Dup: one\r\nX-Dup: two\r\nX-Binary: \xff\x00\xfe\r\n\r\n";
        let changed = mutate_query_param(raw, "q", "new%27");
        assert_eq!(changed, b"GET /search?q=new%27&z=1 HTTP/1.1\r\nHoSt: test.local\r\nX-Dup: one\r\nX-Dup: two\r\nX-Binary: \xff\x00\xfe\r\n\r\n");
    }

    #[test]
    fn form_mutation_preserves_all_non_target_wire_bytes_and_rejects_ambiguous_bodies() {
        let raw = b"POST /save HTTP/1.1\r\nHoSt: test.local\r\nContent-Type: application/x-www-form-urlencoded; charset=UTF-8\r\nContent-Length: 22\r\nX-Dup: one\r\nX-Dup: two\r\nX-Binary: \xff\r\n\r\nitem=seed&keep=%ff+raw";
        assert_eq!(form_parameter_names(raw), Some(vec!["item".into(), "keep".into()]));
        let changed = mutate_form_param(raw, "item", "new%27").unwrap();
        assert_eq!(changed, b"POST /save HTTP/1.1\r\nHoSt: test.local\r\nContent-Type: application/x-www-form-urlencoded; charset=UTF-8\r\nContent-Length: 22\r\nX-Dup: one\r\nX-Dup: two\r\nX-Binary: \xff\r\n\r\nitem=new%27&keep=%ff+raw");
        let mut wrong_length = raw.to_vec();
        let length_at = raw.windows(b"Content-Length: 22".len())
            .position(|part| part == b"Content-Length: 22").unwrap();
        wrong_length[length_at + b"Content-Length: 2".len()] = b'3';
        assert!(form_parameter_names(&wrong_length).is_none());
        let ambiguous = b"POST /save HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\nTransfer-Encoding: chunked\r\n\r\nitem=seed";
        assert!(form_parameter_names(ambiguous).is_none());
    }

    #[test]
    fn duplicate_named_query_and_form_values_are_distinct_raw_insertion_points() {
        let get = b"GET /search?q=first&x=keep&q=second HTTP/1.1\r\nHoSt: test.local\r\nX-Dup: one\r\nX-Dup: two\r\nX-Binary: \xff\r\n\r\n";
        let first = mutate_query_param(get, "q", "probe");
        assert_eq!(first, b"GET /search?q=probe&x=keep&q=second HTTP/1.1\r\nHoSt: test.local\r\nX-Dup: one\r\nX-Dup: two\r\nX-Binary: \xff\r\n\r\n");
        let second = mutate_query_param_occurrence(get, "q", 1, "probe", false).unwrap();
        assert_eq!(second, b"GET /search?q=first&x=keep&q=probe HTTP/1.1\r\nHoSt: test.local\r\nX-Dup: one\r\nX-Dup: two\r\nX-Binary: \xff\r\n\r\n");
        assert!(mutate_query_param_occurrence(get, "q", 2, "probe", false).is_none());

        let body = b"item=first&x=keep&item=second";
        let post = [format!("POST /save HTTP/1.1\r\nHoSt: test.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nX-Binary: ", body.len()).into_bytes(),
            vec![0xff, b'\r', b'\n', b'\r', b'\n'], body.to_vec()].concat();
        assert_eq!(form_parameter_names(&post), Some(vec!["item".into(), "x".into(), "item".into()]));
        let first = mutate_form_param(&post, "item", "probe").unwrap();
        assert!(first.ends_with(b"item=probe&x=keep&item=second"));
        let second = mutate_form_param_occurrence(&post, "item", 1, "probe").unwrap();
        assert!(second.starts_with(&post[..post.len() - body.len()]));
        assert!(second.ends_with(b"item=first&x=keep&item=probe"));
        assert!(mutate_form_param_occurrence(&post, "item", 2, "probe").is_none());
    }
}
