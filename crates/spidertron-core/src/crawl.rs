use base64::Engine;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CrawlUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: String,
}

impl CrawlUrl {
    pub fn use_tls(&self) -> bool {
        self.scheme.eq_ignore_ascii_case("https")
    }

    pub fn is_default_port(&self) -> bool {
        (self.scheme == "http" && self.port == 80) || (self.scheme == "https" && self.port == 443)
    }

    pub fn host_header(&self) -> String {
        let host_part = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.is_default_port() {
            host_part
        } else {
            format!("{host_part}:{}", self.port)
        }
    }

    pub fn request_target(&self) -> String {
        if self.query.is_empty() {
            self.path.clone()
        } else {
            format!("{}?{}", self.path, self.query)
        }
    }

    pub fn display_url(&self) -> String {
        format!("{}://{}{}", self.scheme, self.host_header(), self.request_target())
    }

    pub fn origin_key(&self) -> String {
        format!("{}://{}:{}", self.scheme, self.host, self.port)
    }

    pub fn path_key(&self) -> String {
        format!("{}://{}:{}{}", self.scheme, self.host, self.port, self.path)
    }

    pub fn with_path(&self, path: &str) -> Self {
        Self {
            scheme: self.scheme.clone(),
            host: self.host.clone(),
            port: self.port,
            path: normalize_crawl_path(path),
            query: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickScanTarget {
    pub url: CrawlUrl,
    pub explicit_scheme: bool,
    pub explicit_port: bool,
}

/// Parse a user-provided domain or URL (e.g. `example.com`, `https://app.example.com/v1`,
/// `127.0.0.1:8080`) into a normalized `QuickScanTarget`.
pub fn parse_quickscan_target(raw: &str) -> Result<QuickScanTarget, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("target domain or URL is required".into());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("target must not contain whitespace or control characters".into());
    }

    let (scheme, explicit_scheme, rest) = if let Some(idx) = trimmed.find("://") {
        let sch = trimmed[..idx].to_ascii_lowercase();
        if sch != "http" && sch != "https" {
            return Err(format!("unsupported URL scheme `{sch}` (use http or https)"));
        }
        (sch, true, &trimmed[idx + 3..])
    } else {
        ("https".to_string(), false, trimmed)
    };

    // Strip any fragment
    let without_frag = rest.split('#').next().unwrap_or(rest);
    // Split authority from path/query
    let (authority, path_and_query) = match without_frag.find(['/', '?']) {
        Some(idx) => (&without_frag[..idx], &without_frag[idx..]),
        None => (without_frag, "/"),
    };

    // Reject embedded userinfo (`user:pass@host`) to avoid accidental credential leaks
    if authority.contains('@') {
        return Err("target must not contain userinfo (`@`)".into());
    }

    let (host, parsed_port) = parse_authority(authority)?;
    validate_host(&host)?;

    let explicit_port = parsed_port.is_some();
    let (final_scheme, final_port) = match (explicit_scheme, parsed_port) {
        (true, Some(p)) => (scheme, p),
        (true, None) => {
            let p = if scheme == "https" { 443 } else { 80 };
            (scheme, p)
        }
        (false, Some(p)) => {
            let inferred = if p == 443 || p == 8443 { "https" } else { "http" };
            (inferred.to_string(), p)
        }
        (false, None) => ("https".to_string(), 443),
    };

    let (raw_path, query) = if let Some(q_idx) = path_and_query.find('?') {
        (&path_and_query[..q_idx], &path_and_query[q_idx + 1..])
    } else {
        (path_and_query, "")
    };

    let path = normalize_crawl_path(if raw_path.is_empty() { "/" } else { raw_path });

    Ok(QuickScanTarget {
        url: CrawlUrl {
            scheme: final_scheme,
            host,
            port: final_port,
            path,
            query: query.to_string(),
        },
        explicit_scheme,
        explicit_port,
    })
}

fn parse_authority(authority: &str) -> Result<(String, Option<u16>), String> {
    if authority.is_empty() {
        return Err("target host is empty".into());
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err("unclosed IPv6 bracket in target host".into());
        };
        let host = rest[..end].to_ascii_lowercase();
        let tail = &rest[end + 1..];
        if tail.is_empty() {
            return Ok((host, None));
        }
        if let Some(p_str) = tail.strip_prefix(':') {
            let p: u16 = p_str
                .parse()
                .map_err(|_| format!("invalid port `{p_str}`"))?;
            if p == 0 {
                return Err("port must be between 1 and 65535".into());
            }
            return Ok((host, Some(p)));
        }
        return Err(format!("unexpected trailing host characters `{tail}`"));
    }

    if let Some((h, p_str)) = authority.rsplit_once(':') {
        if !h.contains(':') {
            let p: u16 = p_str
                .parse()
                .map_err(|_| format!("invalid port `{p_str}`"))?;
            if p == 0 {
                return Err("port must be between 1 and 65535".into());
            }
            return Ok((h.to_ascii_lowercase(), Some(p)));
        }
    }

    Ok((authority.to_ascii_lowercase(), None))
}

fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 {
        return Err("invalid target hostname length".into());
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(format!("invalid hostname `{host}`"));
    }
    let valid = host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    if !valid {
        return Err(format!("invalid characters in hostname `{host}`"));
    }
    Ok(())
}

/// Normalize path dots (`.` / `..`) while preserving leading slash.
pub fn normalize_crawl_path(raw: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    let keep_trailing_slash = raw.len() > 1 && raw.ends_with('/');
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else if keep_trailing_slash {
        format!("/{}/", stack.join("/"))
    } else {
        format!("/{}", stack.join("/"))
    }
}

/// Resolve a relative, root-relative, protocol-relative, or absolute HTTP(S) reference against `base`.
pub fn resolve_url(base: &CrawlUrl, raw_ref: &str) -> Option<CrawlUrl> {
    let decoded = decode_basic_html_entities(raw_ref.trim());
    let s = decoded.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    if s.chars().any(|c| c.is_control()) {
        return None;
    }

    let lower = s.to_ascii_lowercase();
    for skip_scheme in ["javascript:", "mailto:", "tel:", "data:", "blob:", "about:", "ftp:"] {
        if lower.starts_with(skip_scheme) {
            return None;
        }
    }

    if lower.starts_with("http://") || lower.starts_with("https://") {
        return parse_quickscan_target(s).ok().map(|t| t.url);
    }

    if let Some(proto_rel) = s.strip_prefix("//") {
        let combined = format!("{}:{}", base.scheme, format!("//{proto_rel}"));
        return parse_quickscan_target(&combined).ok().map(|t| t.url);
    }

    let without_frag = s.split('#').next().unwrap_or(s);
    if without_frag.is_empty() {
        return None;
    }

    if let Some(q) = without_frag.strip_prefix('?') {
        return Some(CrawlUrl {
            scheme: base.scheme.clone(),
            host: base.host.clone(),
            port: base.port,
            path: base.path.clone(),
            query: q.to_string(),
        });
    }

    let (path_part, query_part) = match without_frag.find('?') {
        Some(idx) => (&without_frag[..idx], &without_frag[idx + 1..]),
        None => (without_frag, ""),
    };

    let resolved_path = if path_part.starts_with('/') {
        normalize_crawl_path(path_part)
    } else {
        let dir = match base.path.rfind('/') {
            Some(idx) => &base.path[..=idx],
            None => "/",
        };
        normalize_crawl_path(&format!("{dir}{path_part}"))
    };

    Some(CrawlUrl {
        scheme: base.scheme.clone(),
        host: base.host.clone(),
        port: base.port,
        path: resolved_path,
        query: query_part.to_string(),
    })
}

fn decode_basic_html_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&#38;", "&")
        .replace("&#x26;", "&")
}

/// Skip static binary/media/style extensions during Quickscan crawling so budget stays on
/// pages, APIs, scripts, and config endpoints.
pub fn is_crawlable_asset(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    // Compressed XML sitemaps are discovery documents, not downloadable archives.
    if lower.ends_with(".xml.gz") {
        return true;
    }
    let skip_exts = [
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".bmp", ".avif", ".tif", ".tiff",
        ".woff", ".woff2", ".ttf", ".eot", ".otf",
        ".mp4", ".webm", ".mp3", ".wav", ".ogg", ".avi", ".mov", ".m4a",
        ".pdf", ".zip", ".gz", ".tar", ".tgz", ".bz2", ".xz", ".7z", ".rar",
        ".dmg", ".exe", ".msi", ".deb", ".rpm", ".apk", ".wasm", ".css",
    ];
    !skip_exts.iter().any(|ext| lower.ends_with(ext))
}

fn encode_form_component(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => out.push(char::from(*byte)),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn html_attribute<'a>(attributes: &'a str, wanted: &str) -> Option<Option<&'a str>> {
    let bytes = attributes.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        while index < bytes.len() && (bytes[index].is_ascii_whitespace() || bytes[index] == b'/') {
            index += 1;
        }
        let start = index;
        while index < bytes.len() && !bytes[index].is_ascii_whitespace()
            && !matches!(bytes[index], b'=' | b'/' | b'>') {
            index += 1;
        }
        if index == start { index += 1; continue; }
        let name = &attributes[start..index];
        while index < bytes.len() && bytes[index].is_ascii_whitespace() { index += 1; }
        let mut value = None;
        if index < bytes.len() && bytes[index] == b'=' {
            index += 1;
            while index < bytes.len() && bytes[index].is_ascii_whitespace() { index += 1; }
            if index < bytes.len() && matches!(bytes[index], b'\'' | b'"') {
                let quote = bytes[index];
                index += 1;
                let value_start = index;
                while index < bytes.len() && bytes[index] != quote { index += 1; }
                value = attributes.get(value_start..index);
                if index < bytes.len() { index += 1; }
            } else {
                let value_start = index;
                while index < bytes.len() && !bytes[index].is_ascii_whitespace()
                    && bytes[index] != b'>' { index += 1; }
                value = attributes.get(value_start..index);
            }
        }
        if name.eq_ignore_ascii_case(wanted) { return Some(value); }
    }
    None
}

fn html_has_boolean_attribute(attributes: &str, wanted: &str) -> bool {
    html_attribute(attributes, wanted).is_some()
}

fn push_static_form_pair(pairs: &mut Vec<String>, name: &str, value: &str,
    multiline: bool) -> Option<()> {
    let name = decode_basic_html_entities(name);
    let value = decode_basic_html_entities(value);
    let value = if multiline {
        value.replace("\r\n", "\n").replace('\r', "\n").replace('\n', "\r\n")
    } else { value };
    if pairs.len() == 16 || name.len() > 64 || value.len() > 256
        || name.chars().any(char::is_control)
        || value.chars().any(|c| c.is_control() && !(multiline && matches!(c, '\r' | '\n'))) {
        return None;
    }
    pairs.push(format!("{}={}", encode_form_component(&name), encode_form_component(&value)));
    Some(())
}

fn static_select_values(attrs: &str, body: &str) -> Option<Vec<(String, String)>> {
    static OPTION_RE: OnceLock<Regex> = OnceLock::new();
    static OPTGROUP_RE: OnceLock<Regex> = OnceLock::new();
    let option_re = OPTION_RE.get_or_init(|| Regex::new(r"(?is)<option\b([^>]*)>")
        .expect("valid option regex"));
    let optgroup_re = OPTGROUP_RE.get_or_init(|| Regex::new(r"(?is)<optgroup\b")
        .expect("valid optgroup regex"));
    if html_has_boolean_attribute(attrs, "disabled") { return Some(Vec::new()); }
    let Some(name) = html_attribute(attrs, "name").flatten().filter(|name| !name.is_empty())
        else { return Some(Vec::new()); };
    if optgroup_re.is_match(body) { return None; }
    if html_attribute(attrs, "size").flatten().is_some_and(|size| size != "1") {
        return None;
    }
    let options: Vec<_> = option_re.captures_iter(body).collect();
    if options.len() > 32 { return None; }
    let multiple = html_has_boolean_attribute(attrs, "multiple");
    let mut candidates = Vec::new();
    for (index, option) in options.iter().enumerate() {
        let opening = option.get(0)?;
        let content_end = options.get(index + 1).and_then(|next| next.get(0))
            .map(|next| next.start()).unwrap_or(body.len());
        let content = body.get(opening.end()..content_end)?;
        let text = content.split('<').next().unwrap_or("");
        let trailing = content.get(text.len()..)?;
        if !trailing.is_empty() && !trailing.to_ascii_lowercase().starts_with("</option") {
            return None;
        }
        let value = if let Some(value) = html_attribute(&option[1], "value").flatten() {
            value.to_string()
        } else {
            text.split_ascii_whitespace().collect::<Vec<_>>().join(" ")
        };
        candidates.push((value, html_has_boolean_attribute(&option[1], "selected"),
            html_has_boolean_attribute(&option[1], "disabled")));
    }
    let selected: Vec<_> = if multiple {
        candidates.iter().filter(|(_, selected, disabled)| *selected && !*disabled)
            .map(|(value, _, _)| value.as_str()).collect()
    } else {
        candidates.iter().rev().find(|(_, selected, _)| *selected)
            .or_else(|| candidates.iter().find(|(_, _, disabled)| !*disabled))
            .filter(|(_, _, disabled)| !*disabled)
            .map(|(value, _, _)| vec![value.as_str()]).unwrap_or_default()
    };
    if html_has_boolean_attribute(attrs, "required")
        && (selected.is_empty() || (!multiple && selected[0].is_empty())) {
        return None;
    }
    Some(selected.into_iter().map(|value| (name.to_string(), value.to_string())).collect())
}

/// Build one bounded static GET query from default-valued, simple input controls.
/// An unsupported named control suppresses the variant instead of sending an incomplete form.
fn static_get_form_query(form_html: &str) -> Option<String> {
    #[derive(PartialEq, Eq)]
    enum ControlKind { Input, Select, Textarea }
    static INPUT_RE: OnceLock<Regex> = OnceLock::new();
    static SELECT_RE: OnceLock<Regex> = OnceLock::new();
    static SELECT_TAG_RE: OnceLock<Regex> = OnceLock::new();
    static TEXTAREA_RE: OnceLock<Regex> = OnceLock::new();
    static TEXTAREA_TAG_RE: OnceLock<Regex> = OnceLock::new();
    static ATTR_RE: OnceLock<Regex> = OnceLock::new();
    let input_re = INPUT_RE.get_or_init(|| Regex::new(r"(?is)<input\b([^>]*)>").expect("valid input regex"));
    let select_re = SELECT_RE.get_or_init(|| Regex::new(r"(?is)<select\b([^>]*)>(.*?)</select\s*>")
        .expect("valid select regex"));
    let select_tag_re = SELECT_TAG_RE.get_or_init(|| Regex::new(r"(?is)<select\b")
        .expect("valid select tag regex"));
    let textarea_re = TEXTAREA_RE.get_or_init(|| Regex::new(r"(?is)<textarea\b([^>]*)>(.*?)</textarea\s*>")
        .expect("valid textarea regex"));
    let textarea_tag_re = TEXTAREA_TAG_RE.get_or_init(|| Regex::new(r"(?is)<textarea\b")
        .expect("valid textarea tag regex"));
    let attr_re = ATTR_RE.get_or_init(|| Regex::new(
        r#"(?i)(?:^|\s)(type|name|value)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#
    ).expect("valid input attribute regex"));
    if select_tag_re.find_iter(form_html).count() != select_re.find_iter(form_html).count() {
        return None;
    }
    if textarea_tag_re.find_iter(form_html).count() != textarea_re.find_iter(form_html).count() {
        return None;
    }

    let mut pairs = Vec::new();
    let mut controls = Vec::new();
    for input in input_re.captures_iter(form_html) {
        controls.push((input.get(0)?.start(), ControlKind::Input, input.get(1)?.as_str(), ""));
    }
    for select in select_re.captures_iter(form_html) {
        controls.push((select.get(0)?.start(), ControlKind::Select, select.get(1)?.as_str(),
            select.get(2)?.as_str()));
    }
    for textarea in textarea_re.captures_iter(form_html) {
        controls.push((textarea.get(0)?.start(), ControlKind::Textarea, textarea.get(1)?.as_str(),
            textarea.get(2)?.as_str()));
    }
    controls.sort_by_key(|control| control.0);
    for (_, kind, attrs, body) in controls {
        if kind == ControlKind::Select {
            for (name, value) in static_select_values(attrs, body)? {
                push_static_form_pair(&mut pairs, &name, &value, false)?;
            }
            continue;
        }
        if kind == ControlKind::Textarea {
            if html_has_boolean_attribute(attrs, "disabled") { continue; }
            let Some(name) = html_attribute(attrs, "name").flatten().filter(|name| !name.is_empty())
                else { continue; };
            if html_attribute(attrs, "wrap").flatten()
                .is_some_and(|wrap| wrap.eq_ignore_ascii_case("hard"))
                || html_attribute(attrs, "dirname").is_some() {
                return None;
            }
            let value = body.strip_prefix("\r\n").or_else(|| body.strip_prefix('\n'))
                .or_else(|| body.strip_prefix('\r')).unwrap_or(body);
            if html_has_boolean_attribute(attrs, "required") && value.is_empty() { return None; }
            push_static_form_pair(&mut pairs, name, value, true)?;
            continue;
        }
        if html_has_boolean_attribute(attrs, "disabled") { continue; }
        let mut kind = "text";
        let mut name = None;
        let mut value = None;
        for attribute in attr_re.captures_iter(attrs) {
            let raw = attribute.get(2).or_else(|| attribute.get(3))
                .or_else(|| attribute.get(4)).map(|value| value.as_str()).unwrap_or("");
            if attribute[1].eq_ignore_ascii_case("type") { kind = raw; }
            else if attribute[1].eq_ignore_ascii_case("name") { name = Some(raw); }
            else { value = Some(raw); }
        }
        let Some(name) = name.filter(|name| !name.is_empty()) else { continue; };
        if matches!(kind.to_ascii_lowercase().as_str(), "submit" | "image" | "button" | "reset") {
            continue;
        }
        if matches!(kind.to_ascii_lowercase().as_str(), "checkbox" | "radio") {
            if !html_has_boolean_attribute(attrs, "checked") {
                if html_has_boolean_attribute(attrs, "required") { return None; }
                continue;
            }
            value.get_or_insert("on");
        } else if !matches!(kind.to_ascii_lowercase().as_str(),
            "text" | "search" | "hidden" | "email" | "url" | "tel" | "number") {
            return None;
        }
        if html_has_boolean_attribute(attrs, "required") && value.unwrap_or("").is_empty() {
            return None;
        }
        push_static_form_pair(&mut pairs, name, value.unwrap_or(""), false)?;
    }
    let query = pairs.join("&");
    (query.len() <= 1024).then_some(query)
}

fn static_get_submitter_query(base_query: Option<&str>, tag: &str, attrs: &str,
    kind: &str) -> Option<String> {
    static ATTR_RE: OnceLock<Regex> = OnceLock::new();
    let attr_re = ATTR_RE.get_or_init(|| Regex::new(
        r#"(?i)(?:^|\s)(name|value)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#
    ).expect("valid submitter value regex"));
    let base = base_query?;
    let mut name = None;
    let mut value = None;
    for attribute in attr_re.captures_iter(attrs) {
        let raw = attribute.get(2).or_else(|| attribute.get(3))
            .or_else(|| attribute.get(4)).map(|value| value.as_str()).unwrap_or("");
        if attribute[1].eq_ignore_ascii_case("name") { name = Some(raw); }
        else { value = Some(raw); }
    }
    let name = name.filter(|name| !name.is_empty());
    if name.is_some_and(|name| name.len() > 64 || name.chars().any(char::is_control))
        || value.is_some_and(|value| value.len() > 256 || value.chars().any(char::is_control)) {
        return None;
    }
    let suffix = if tag.eq_ignore_ascii_case("input") && kind.eq_ignore_ascii_case("image") {
        let prefix = name.map(|name| format!("{}.",
            encode_form_component(&decode_basic_html_entities(name)))).unwrap_or_default();
        format!("{prefix}x=0&{prefix}y=0")
    } else if let Some(name) = name {
        // A button without a value submits an empty value; an input submit button
        // without one has a user-agent default label, which static mode cannot infer.
        if tag.eq_ignore_ascii_case("input") && value.is_none() { return None; }
        format!("{}={}", encode_form_component(&decode_basic_html_entities(name)),
            encode_form_component(&decode_basic_html_entities(value.unwrap_or(""))))
    } else {
        return (!base.is_empty()).then(|| base.to_string());
    };
    let query = if base.is_empty() { suffix } else { format!("{base}&{suffix}") };
    (query.len() <= 1024).then_some(query)
}

fn resolve_static_form_action(document_url: &CrawlUrl, effective_base: &CrawlUrl,
    action: Option<&str>) -> Option<CrawlUrl> {
    match action.map(str::trim) {
        None | Some("") => Some(document_url.clone()),
        Some(action) => resolve_url(effective_base, action),
    }
}

/// Extract HTTP(S) URLs from HTML links/resources and GET form actions.
/// Static form query variants use only bounded default-valued simple input controls;
/// the browser engine handles rendered controls from the live DOM.
pub fn extract_html_links(base: &CrawlUrl, html: &str) -> Vec<CrawlUrl> {
    extract_html_links_impl(base, html, false)
}

/// Static crawl additionally inspects bounded inline classic/module script text.
pub fn extract_html_links_with_inline_scripts(base: &CrawlUrl, html: &str) -> Vec<CrawlUrl> {
    extract_html_links_impl(base, html, true)
}

fn extract_html_links_impl(base: &CrawlUrl, html: &str, include_inline_scripts: bool) -> Vec<CrawlUrl> {
    static ATTR_RE: OnceLock<Regex> = OnceLock::new();
    let re = ATTR_RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:href|src)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))"#)
            .expect("valid html link regex")
    });
    static FORM_RE: OnceLock<Regex> = OnceLock::new();
    static FORM_ATTR_RE: OnceLock<Regex> = OnceLock::new();
    static SUBMITTER_RE: OnceLock<Regex> = OnceLock::new();
    static SUBMITTER_ATTR_RE: OnceLock<Regex> = OnceLock::new();
    static SENSITIVE_INPUT_RE: OnceLock<Regex> = OnceLock::new();
    static META_RE: OnceLock<Regex> = OnceLock::new();
    static META_ATTR_RE: OnceLock<Regex> = OnceLock::new();
    static BASE_RE: OnceLock<Regex> = OnceLock::new();
    static BASE_HREF_RE: OnceLock<Regex> = OnceLock::new();
    static SCRIPT_RE: OnceLock<Regex> = OnceLock::new();
    static HTMX_TAG_RE: OnceLock<Regex> = OnceLock::new();
    let form_re = FORM_RE.get_or_init(||
        Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form\s*>").expect("valid form regex"));
    let form_attr_re = FORM_ATTR_RE.get_or_init(||
        Regex::new(r#"(?i)(?:^|\s)(method|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#)
            .expect("valid form attribute regex"));
    let submitter_re = SUBMITTER_RE.get_or_init(||
        Regex::new(r"(?is)<(button|input)\b([^>]*)>").expect("valid submitter tag regex"));
    let submitter_attr_re = SUBMITTER_ATTR_RE.get_or_init(||
        Regex::new(r#"(?i)(?:^|\s)(type|formaction|formmethod)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#)
            .expect("valid submitter attribute regex"));
    let sensitive_input_re = SENSITIVE_INPUT_RE.get_or_init(||
        Regex::new(r#"(?is)<input\b[^>]*\btype\s*=\s*(?:"(?:password|file)"|'(?:password|file)'|(?:password|file)(?:\s|/|>))"#)
            .expect("valid sensitive input regex"));
    let meta_re = META_RE.get_or_init(||
        Regex::new(r"(?is)<meta\b([^>]*)>").expect("valid meta tag regex"));
    let meta_attr_re = META_ATTR_RE.get_or_init(||
        Regex::new(r#"(?i)(?:^|\s)(http-equiv|content)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#)
            .expect("valid meta attribute regex"));
    let base_re = BASE_RE.get_or_init(||
        Regex::new(r"(?is)<base\b([^>]*)>").expect("valid base tag regex"));
    let base_href_re = BASE_HREF_RE.get_or_init(||
        Regex::new(r#"(?i)(?:^|\s)href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#)
            .expect("valid base href regex"));
    let script_re = SCRIPT_RE.get_or_init(||
        Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script\s*>").expect("valid inline script regex"));
    let htmx_tag_re = HTMX_TAG_RE.get_or_init(||
        Regex::new(r"(?is)<[a-z][a-z0-9:-]*\b([^<>]*)>").expect("valid htmx tag regex"));

    let base_tags: Vec<_> = base_re.captures_iter(html).collect();
    let mut effective_base = base.clone();
    for tag in &base_tags {
        let Some(href) = base_href_re.captures(&tag[1]) else {
            continue;
        };
        let raw = href.get(1).or_else(|| href.get(2))
            .or_else(|| href.get(3)).map(|value| value.as_str()).unwrap_or("");
        if let Some(url) = resolve_url(base, raw) {
            effective_base = url;
        }
        break;
    }

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut base_tag_index = 0;
    for caps in re.captures_iter(html) {
        let attr_start = caps.get(0).map(|capture| capture.start()).unwrap_or(0);
        while base_tag_index < base_tags.len()
            && base_tags[base_tag_index].get(0).is_some_and(|tag| tag.end() <= attr_start)
        {
            base_tag_index += 1;
        }
        if base_tags.get(base_tag_index).and_then(|tag| tag.get(0))
            .is_some_and(|tag| tag.start() <= attr_start)
        {
            continue;
        }
        let raw = caps
            .get(1)
            .or_else(|| caps.get(2))
            .or_else(|| caps.get(3))
            .map(|m| m.as_str())
            .unwrap_or("");
        if let Some(url) = resolve_url(&effective_base, raw) {
            if is_crawlable_asset(&url.path) && seen.insert(url.clone()) {
                out.push(url);
            }
        }
    }
    // Inline classic and module scripts can contain route strings even when
    // there is no external .js file for Quickscan to fetch. Data blocks are
    // deliberately excluded; they are not executable JavaScript.
    if include_inline_scripts {
        let mut htmx_paths = 0;
        for tag in htmx_tag_re.captures_iter(html).take(500) {
            let attrs = &tag[1];
            if html_has_boolean_attribute(attrs, "disabled") { continue; }
            let Some(raw) = html_attribute(attrs, "hx-get")
                .or_else(|| html_attribute(attrs, "data-hx-get"))
                .flatten().filter(|raw| !raw.is_empty() && raw.len() <= 2048
                    && !raw.contains(['{', '}'])) else { continue; };
            let raw = decode_basic_html_entities(raw);
            if let Some(url) = resolve_url(&effective_base, &raw) {
                if is_crawlable_asset(&url.path) && seen.insert(url.clone()) {
                    out.push(url);
                    htmx_paths += 1;
                    if htmx_paths == 60 { break; }
                }
            }
        }
        let mut inline_paths = 0;
        for script in script_re.captures_iter(html).take(16) {
            if html_attribute(&script[1], "src").is_some() || script[2].len() > 65_536 {
                continue;
            }
            let kind = html_attribute(&script[1], "type")
                .flatten().unwrap_or("").trim().to_ascii_lowercase();
            let mime = kind.split(';').next().unwrap_or("").trim();
            if !matches!(mime, "" | "module" | "text/javascript" | "application/javascript"
                | "text/ecmascript" | "application/ecmascript") {
                continue;
            }
            for url in extract_js_paths(base, &script[2]) {
                if seen.insert(url.clone()) {
                    out.push(url);
                    inline_paths += 1;
                    if inline_paths == 60 { break; }
                }
            }
            if inline_paths == 60 { break; }
        }
    }
    for form in form_re.captures_iter(html) {
        if sensitive_input_re.is_match(&form[2]) { continue; }
        let mut method = "get";
        let mut action = None;
        for attribute in form_attr_re.captures_iter(&form[1]) {
            let value = attribute.get(2).or_else(|| attribute.get(3))
                .or_else(|| attribute.get(4)).map(|value| value.as_str()).unwrap_or("");
            if attribute[1].eq_ignore_ascii_case("method") {
                method = value;
            } else {
                action = Some(value);
            }
        }
        let form_query = static_get_form_query(&form[2]);
        if method.eq_ignore_ascii_case("get") {
            if let Some(url) = resolve_static_form_action(base, &effective_base, action) {
                if is_crawlable_asset(&url.path) && seen.insert(url.clone()) {
                    out.push(url);
                }
            }
        }
        for submitter in submitter_re.captures_iter(&form[2]).take(32) {
            if html_has_boolean_attribute(&submitter[2], "disabled") { continue; }
            let mut kind = if submitter[1].eq_ignore_ascii_case("button") { "submit" } else { "text" };
            let mut submitter_method = method;
            let mut submitter_action = action;
            for attribute in submitter_attr_re.captures_iter(&submitter[2]) {
                let value = attribute.get(2).or_else(|| attribute.get(3))
                    .or_else(|| attribute.get(4)).map(|value| value.as_str()).unwrap_or("");
                if attribute[1].eq_ignore_ascii_case("type") { kind = value; }
                else if attribute[1].eq_ignore_ascii_case("formmethod") { submitter_method = value; }
                else { submitter_action = Some(value); }
            }
            if !(kind.eq_ignore_ascii_case("submit")
                || (submitter[1].eq_ignore_ascii_case("input") && kind.eq_ignore_ascii_case("image")))
                || !submitter_method.eq_ignore_ascii_case("get") { continue; }
            if let Some(url) = resolve_static_form_action(base, &effective_base, submitter_action) {
                if is_crawlable_asset(&url.path) && seen.insert(url.clone()) {
                    out.push(url.clone());
                }
                if let Some(query) = static_get_submitter_query(form_query.as_deref(),
                    &submitter[1], &submitter[2], kind) {
                    let mut submitted = url;
                    submitted.query = query;
                    if is_crawlable_asset(&submitted.path) && seen.insert(submitted.clone()) {
                        out.push(submitted);
                    }
                }
            }
        }
        if method.eq_ignore_ascii_case("get") {
            if let Some(query) = form_query.as_ref().filter(|query| !query.is_empty()) {
                if let Some(mut submitted) = resolve_static_form_action(base, &effective_base, action) {
                    submitted.query = query.clone();
                    if is_crawlable_asset(&submitted.path) && seen.insert(submitted.clone()) {
                        out.push(submitted);
                    }
                }
            }
        }
    }
    for meta in meta_re.captures_iter(html) {
        let mut http_equiv = None;
        let mut content = None;
        let mut duplicate = false;
        for attr in meta_attr_re.captures_iter(&meta[1]) {
            let value = attr.get(2).or_else(|| attr.get(3))
                .or_else(|| attr.get(4)).map(|value| value.as_str()).unwrap_or("");
            let slot = if attr[1].eq_ignore_ascii_case("http-equiv") {
                &mut http_equiv
            } else {
                &mut content
            };
            if slot.replace(value).is_some() {
                duplicate = true;
                break;
            }
        }
        if duplicate || !http_equiv.is_some_and(|value: &str| value.eq_ignore_ascii_case("refresh")) {
            continue;
        }
        let Some(raw_url) = content.and_then(refresh_redirect_url) else {
            continue;
        };
        if let Some(url) = resolve_url(&effective_base, raw_url) {
            if is_crawlable_asset(&url.path) && seen.insert(url.clone()) {
                out.push(url);
            }
        }
    }
    out
}

fn refresh_redirect_url(content: &str) -> Option<&str> {
    let (delay, assignment) = content.split_once(';')?;
    if delay.trim().is_empty() || !delay.trim().bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let (name, raw_url) = assignment.split_once('=')?;
    if !name.trim().eq_ignore_ascii_case("url") {
        return None;
    }
    let raw_url = raw_url.trim();
    let url = raw_url.strip_prefix('"').and_then(|part| part.strip_suffix('"'))
        .or_else(|| raw_url.strip_prefix('\'').and_then(|part| part.strip_suffix('\'')))
        .unwrap_or(raw_url);
    (!url.trim().is_empty()).then_some(url.trim())
}

/// Extract the redirect URL from an HTTP Refresh response header.
pub fn extract_refresh_header_url(base: &CrawlUrl, value: &str) -> Option<CrawlUrl> {
    let raw_url = refresh_redirect_url(value)?;
    let url = resolve_url(base, raw_url)?;
    is_crawlable_asset(&url.path).then_some(url)
}

/// Extract bounded `rel=next` targets from one RFC 8288 Link field value.
pub fn extract_next_link_header_urls(base: &CrawlUrl, value: &str) -> Vec<CrawlUrl> {
    extract_link_header_urls_for_relation(base, value, "next")
}

/// Extract machine-readable service descriptions advertised by RFC 8631.
pub fn extract_service_desc_link_header_urls(base: &CrawlUrl, value: &str) -> Vec<CrawlUrl> {
    extract_link_header_urls_for_relation(base, value, "service-desc")
}

/// A bounded site-provided `rel=sitemap` hint. This relation is not part of
/// the Sitemap protocol, so only sitemap-shaped document paths are admitted.
pub fn extract_sitemap_link_header_urls(base: &CrawlUrl, value: &str) -> Vec<CrawlUrl> {
    extract_link_header_urls_for_relation(base, value, "sitemap")
        .into_iter()
        .filter(|url| {
            let path = url.path.to_ascii_lowercase();
            path.ends_with(".xml") || path.ends_with(".xml.gz") || {
                let name = path.rsplit('/').next().unwrap_or("");
                name.starts_with("sitemap") && name.ends_with(".txt")
            }
        })
        .collect()
}

fn extract_link_header_urls_for_relation(base: &CrawlUrl, value: &str, wanted: &str) -> Vec<CrawlUrl> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in split_link_field(value, b',').into_iter().take(32) {
        let item = item.trim();
        let Some(target) = item.strip_prefix('<').and_then(|part| part.split_once('>')) else {
            continue;
        };
        if target.0.is_empty() || target.0.len() > 2048 {
            continue;
        }
        let mut relation = None;
        let mut saw_relation = false;
        for parameter in split_link_field(target.1, b';').into_iter().skip(1).take(16) {
            let Some((name, value)) = parameter.split_once('=') else { continue; };
            if !name.trim().eq_ignore_ascii_case("rel") || saw_relation {
                continue;
            }
            saw_relation = true;
            let value = value.trim();
            let value = if value.starts_with('"') {
                let Some(inner) = value.strip_prefix('"').and_then(|part| part.strip_suffix('"')) else {
                    continue;
                };
                let mut unescaped = String::with_capacity(inner.len());
                let mut chars = inner.chars();
                while let Some(ch) = chars.next() {
                    unescaped.push(if ch == '\\' { chars.next().unwrap_or('\\') } else { ch });
                }
                unescaped
            } else {
                value.to_string()
            };
            relation = Some(value);
        }
        if !relation.as_deref().is_some_and(|value|
            value.split_ascii_whitespace().any(|part| part.eq_ignore_ascii_case(wanted))) {
            continue;
        }
        if let Some(url) = resolve_url(base, target.0) {
            if is_crawlable_asset(&url.path) && seen.insert(url.clone()) {
                out.push(url);
            }
        }
    }
    out
}

/// Follow only URL-valued pagination keys in a bounded JSON response body.
/// Opaque cursor tokens are deliberately ignored until an endpoint supplies a URL.
pub fn extract_json_next_urls(base: &CrawlUrl, body: &[u8]) -> Vec<CrawlUrl> {
    if body.len() > 512 * 1024 { return Vec::new(); }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else { return Vec::new(); };
    let Some(object) = value.as_object() else { return Vec::new(); };
    let candidates = [
        object.get("next"),
        object.get("next_url"),
        object.get("links").and_then(|links| links.get("next")),
        object.get("pagination").and_then(|pagination| pagination.get("next")),
    ];
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for candidate in candidates.into_iter().flatten() {
        let raw = candidate.as_str().or_else(|| candidate.get("href").and_then(serde_json::Value::as_str));
        let Some(raw) = raw.map(str::trim) else { continue; };
        if raw.len() > 2048 { continue; }
        let lower = raw.to_ascii_lowercase();
        if !(raw.starts_with('/') || raw.starts_with('?')
            || lower.starts_with("http://") || lower.starts_with("https://")) {
            continue;
        }
        if let Some(url) = resolve_url(base, raw) {
            if is_crawlable_asset(&url.path) && seen.insert(url.clone()) {
                out.push(url);
            }
        }
    }
    out
}

/// Read one same-origin application entry URL from a bounded web app manifest.
/// A relative `start_url` uses the manifest URL as its base.
pub fn extract_manifest_start_url(base: &CrawlUrl, body: &[u8]) -> Option<CrawlUrl> {
    if body.len() > 512 * 1024 { return None; }
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let raw = value.as_object()?.get("start_url")?.as_str()?.trim();
    if raw.is_empty() || raw.len() > 2048 { return None; }
    let url = resolve_url(base, raw)?;
    (url.origin_key() == base.origin_key() && is_crawlable_asset(&url.path)).then_some(url)
}

/// Read at most 16 same-origin task URLs from manifest shortcuts in order.
pub fn extract_manifest_shortcut_urls(base: &CrawlUrl, body: &[u8]) -> Vec<CrawlUrl> {
    if body.len() > 512 * 1024 { return Vec::new(); }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else { return Vec::new(); };
    let Some(shortcuts) = value.as_object().and_then(|object| object.get("shortcuts"))
        .and_then(serde_json::Value::as_array) else { return Vec::new(); };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for entry in shortcuts.iter().take(16) {
        let Some(object) = entry.as_object() else { continue; };
        if !object.get("name").and_then(serde_json::Value::as_str)
            .is_some_and(|name| !name.trim().is_empty()) { continue; }
        let Some(raw) = object.get("url")
            .and_then(serde_json::Value::as_str).map(str::trim) else { continue; };
        if raw.is_empty() || raw.len() > 2048 { continue; }
        if let Some(url) = resolve_url(base, raw) {
            if url.origin_key() == base.origin_key()
                && is_crawlable_asset(&url.path) && seen.insert(url.clone()) {
                out.push(url);
            }
        }
    }
    out
}

/// Read concrete GET paths from a bounded OpenAPI 3 or Swagger 2 JSON document.
/// The declared server must resolve to this origin; templated paths and
/// overrides are left for the explicit importer, which can request input.
pub fn extract_openapi_get_urls(base: &CrawlUrl, body: &[u8]) -> Vec<CrawlUrl> {
    if body.len() > 512 * 1024 { return Vec::new(); }
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(body) else { return Vec::new(); };
    let Some(paths) = doc.get("paths").and_then(serde_json::Value::as_object) else {
        return Vec::new();
    };
    let server = if doc.get("openapi").and_then(serde_json::Value::as_str)
        .is_some_and(|version| version.starts_with("3.")) {
        match doc.get("servers") {
            None => Some(base.with_path("/")),
            Some(serde_json::Value::Array(servers)) if servers.is_empty() => Some(base.with_path("/")),
            Some(serde_json::Value::Array(servers)) => servers.iter().filter_map(|entry| {
                let raw = entry.get("url")?.as_str()?;
                if raw.contains(['{', '}', '?', '#']) { return None; }
                let url = resolve_url(base, raw)?;
                (url.origin_key() == base.origin_key() && url.query.is_empty()).then_some(url)
            }).next(),
            _ => None,
        }
    } else if doc.get("swagger").and_then(serde_json::Value::as_str) == Some("2.0") {
        // Swagger 2 combines scheme, host, and basePath. Reject definitions
        // that point away from the origin currently being crawled.
        let scheme_allowed = match doc.get("schemes") {
            None => true,
            Some(serde_json::Value::Array(schemes)) => schemes.iter()
                .any(|scheme| scheme.as_str() == Some(base.scheme.as_str())),
            _ => false,
        };
        if !scheme_allowed { return Vec::new(); }
        if let Some(host) = doc.get("host") {
            let Some(host) = host.as_str() else { return Vec::new(); };
            if host.len() > 255 || host.contains(['/', '?', '#', '@']) { return Vec::new(); }
            let Ok(declared) = parse_quickscan_target(&format!("{}://{host}/", base.scheme)) else {
                return Vec::new();
            };
            if declared.url.origin_key() != base.origin_key() { return Vec::new(); }
        }
        let prefix = match doc.get("basePath") {
            None => "/",
            Some(value) => match value.as_str() {
                Some(path) if safe_spec_path(path) => path,
                _ => return Vec::new(),
            },
        };
        Some(base.with_path(prefix))
    } else {
        None
    };
    let Some(server) = server else { return Vec::new(); };
    let mut out = Vec::new();
    for (path, item) in paths {
        if out.len() == 200 { break; }
        if !safe_spec_path(path) {
            continue;
        }
        let Some(item) = item.as_object() else { continue; };
        if item.contains_key("$ref") || item.contains_key("servers") { continue; }
        let Some(get) = item.get("get").and_then(serde_json::Value::as_object) else { continue; };
        if get.contains_key("servers") { continue; }
        let prefix = server.path.trim_end_matches('/');
        let url = server.with_path(&format!("{prefix}{path}"));
        if is_crawlable_asset(&url.path) { out.push(url); }
    }
    out
}

fn safe_spec_path(path: &str) -> bool {
    path.len() <= 256 && path.starts_with('/') && !path.starts_with("//")
        && !path.contains("..") && path.bytes().all(|byte|
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'~' | b'-'))
}

fn split_link_field(value: &str, separator: u8) -> Vec<&str> {
    let bytes = value.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut angle = false;
    let mut escaped = false;
    for (index, byte) in bytes.iter().copied().enumerate() {
        if escaped { escaped = false; continue; }
        if quoted && byte == b'\\' { escaped = true; continue; }
        if byte == b'"' { quoted = !quoted; continue; }
        if !quoted {
            if byte == b'<' { angle = true; }
            else if byte == b'>' { angle = false; }
            else if !angle && byte == separator {
                parts.push(&value[start..index]);
                if parts.len() == 32 { return parts; }
                start = index + 1;
            }
        }
    }
    parts.push(&value[start..]);
    parts
}

/// Extract paths and sitemap URLs from `robots.txt`.
pub fn extract_robots_urls(base: &CrawlUrl, body: &str) -> Vec<CrawlUrl> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in body.lines() {
        let cleaned = line.split('#').next().unwrap_or("").trim();
        let Some((key, val)) = cleaned.split_once(':') else {
            continue;
        };
        let key_l = key.trim().to_ascii_lowercase();
        let val_t = val.trim();
        if val_t.is_empty() {
            continue;
        }
        if key_l == "sitemap" {
            if let Some(url) = resolve_url(base, val_t) {
                if seen.insert(url.clone()) {
                    out.push(url);
                }
            }
        } else if key_l == "allow" || key_l == "disallow" {
            // Strip robots wildcards (`*`, `$`) conservatively.
            let candidate = val_t
                .split('*')
                .next()
                .unwrap_or("")
                .trim_end_matches('$')
                .trim();
            if candidate.starts_with('/') && candidate.len() > 1 {
                if let Some(url) = resolve_url(base, candidate) {
                    if is_crawlable_asset(&url.path) && seen.insert(url.clone()) {
                        out.push(url);
                    }
                }
            }
        }
    }
    out
}

/// Extract sitemap `<loc>` URLs and XHTML alternate page links.
pub fn extract_sitemap_xml_urls(base: &CrawlUrl, xml: &str) -> Vec<CrawlUrl> {
    static ROOT_RE: OnceLock<Regex> = OnceLock::new();
    static DEFAULT_NAMESPACE_RE: OnceLock<Regex> = OnceLock::new();
    static LOC_RE: OnceLock<Regex> = OnceLock::new();
    static NAMESPACE_RE: OnceLock<Regex> = OnceLock::new();
    static ALTERNATE_LINK_RE: OnceLock<Regex> = OnceLock::new();
    static LINK_ATTRIBUTE_RE: OnceLock<Regex> = OnceLock::new();
    // The lightweight tag matcher must not treat examples inside comments or
    // CDATA as live sitemap entries or namespace declarations.
    let Some(cleaned) = strip_sitemap_non_markup(xml) else { return Vec::new(); };
    let mut xml = cleaned.trim_start_matches('\u{feff}').trim();
    if let Some(after) = xml.strip_prefix("<?xml") {
        let Some(end) = after.find("?>") else { return Vec::new(); };
        xml = after[end + 2..].trim_start();
    }
    for _ in 0..4 {
        let Some(after) = xml.strip_prefix("<!--") else { break; };
        let Some(end) = after.find("-->") else { return Vec::new(); };
        xml = after[end + 3..].trim_start();
    }
    let root_re = ROOT_RE.get_or_init(|| Regex::new(
        r"^<(?:(?P<prefix>[a-z_][a-z0-9_.-]*):)?(?P<kind>urlset|sitemapindex)(?P<attrs>\s[^<>]*)?>"
    ).expect("valid sitemap root regex"));
    let Some(root) = root_re.captures(xml) else { return Vec::new(); };
    let prefix = root.name("prefix").map(|part| part.as_str());
    let kind = root.name("kind").unwrap().as_str();
    let closing = match prefix {
        Some(prefix) => format!("</{prefix}:{kind}>"),
        None => format!("</{kind}>"),
    };
    if !xml.ends_with(&closing) { return Vec::new(); }
    let root_attrs = root.name("attrs").map(|part| part.as_str()).unwrap_or("");
    let re = LOC_RE.get_or_init(|| {
        Regex::new(r"(?is)<(?:(?P<open>[a-z_][a-z0-9_.-]*):)?loc\s*>\s*(?P<url>[^<\s]+)\s*</(?:(?P<close>[a-z_][a-z0-9_.-]*):)?loc\s*>")
            .expect("valid sitemap loc regex")
    });
    let namespace_re = NAMESPACE_RE.get_or_init(|| {
        Regex::new(r#"(?is)\bxmlns:([a-z_][a-z0-9_.-]*)\s*=\s*(?:"([^"]+)"|'([^']+)')"#)
            .expect("valid sitemap namespace regex")
    });
    let sitemap_namespace = |namespace: &str| matches!(namespace,
        "http://www.sitemaps.org/schemas/sitemap/0.9"
            | "https://www.sitemaps.org/schemas/sitemap/0.9");
    if let Some(prefix) = prefix {
        let bound = namespace_re.captures_iter(root_attrs).any(|caps|
            &caps[1] == prefix && caps.get(2).or_else(|| caps.get(3))
                .is_some_and(|part| sitemap_namespace(part.as_str())));
        if !bound { return Vec::new(); }
    } else {
        let default_re = DEFAULT_NAMESPACE_RE.get_or_init(|| Regex::new(
            r#"\bxmlns\s*=\s*(?:"([^"]+)"|'([^']+)')"#
        ).expect("valid default sitemap namespace regex"));
        if default_re.captures(root_attrs).is_some_and(|caps|
            caps.get(1).or_else(|| caps.get(2))
                .is_some_and(|part| !sitemap_namespace(part.as_str()))) {
            return Vec::new();
        }
    }
    let mut sitemap_prefixes = HashSet::new();
    let mut xhtml_prefixes = HashSet::new();
    for caps in namespace_re.captures_iter(xml) {
        let Some(prefix) = caps.get(1).map(|part| part.as_str()) else { continue; };
        let Some(namespace) = caps.get(2).or_else(|| caps.get(3)).map(|part| part.as_str()) else { continue; };
        match namespace {
            "http://www.sitemaps.org/schemas/sitemap/0.9"
                | "https://www.sitemaps.org/schemas/sitemap/0.9" => { sitemap_prefixes.insert(prefix); }
            "http://www.w3.org/1999/xhtml" => { xhtml_prefixes.insert(prefix); }
            _ => {}
        }
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for caps in re.captures_iter(xml) {
        let open = caps.name("open").map(|prefix| prefix.as_str());
        let close = caps.name("close").map(|prefix| prefix.as_str());
        if open != close || open.is_some_and(|prefix| !sitemap_prefixes.contains(prefix)) {
            continue;
        }
        if let Some(m) = caps.name("url") {
            if let Some(url) = resolve_url(base, m.as_str()) {
                if is_crawlable_asset(&url.path) && seen.insert(url.clone()) {
                    out.push(url);
                }
            }
        }
    }
    let link_re = ALTERNATE_LINK_RE.get_or_init(|| {
        Regex::new(r"(?is)<(?P<prefix>[a-z_][a-z0-9_.-]*):link\s+(?P<attrs>[^>]*)>")
            .expect("valid sitemap alternate link regex")
    });
    let attr_re = LINK_ATTRIBUTE_RE.get_or_init(|| {
        Regex::new(r#"(?is)(?:^|\s)(rel|href)\s*=\s*(?:"([^"]*)"|'([^']*)')"#)
            .expect("valid sitemap link attribute regex")
    });
    for caps in link_re.captures_iter(xml) {
        if !caps.name("prefix").is_some_and(|prefix| xhtml_prefixes.contains(prefix.as_str())) {
            continue;
        }
        let Some(attrs) = caps.name("attrs") else { continue; };
        let mut rel = None;
        let mut href = None;
        let mut duplicate = false;
        for attr in attr_re.captures_iter(attrs.as_str()) {
            let value = attr.get(2).or_else(|| attr.get(3)).map(|part| part.as_str()).unwrap_or("");
            if attr[1].eq_ignore_ascii_case("rel") {
                duplicate |= rel.replace(value).is_some();
            } else {
                duplicate |= href.replace(value).is_some();
            }
        }
        if duplicate || !rel.is_some_and(|value: &str| value.eq_ignore_ascii_case("alternate")) {
            continue;
        }
        if let Some(url) = href.and_then(|value| resolve_url(base, value)) {
            if is_crawlable_asset(&url.path) && seen.insert(url.clone()) {
                out.push(url);
            }
        }
    }
    out
}

fn strip_sitemap_non_markup(xml: &str) -> Option<String> {
    let mut clean = String::with_capacity(xml.len());
    let mut remaining = xml;
    loop {
        let next = [
            remaining.find("<!--").map(|start| (start, 4, "-->")),
            remaining.find("<![CDATA[").map(|start| (start, 9, "]]>")),
        ].into_iter().flatten().min_by_key(|item| item.0);
        let Some((start, marker_len, end_marker)) = next else { break; };
        clean.push_str(&remaining[..start]);
        let after_marker = &remaining[start + marker_len..];
        let end = after_marker.find(end_marker)?;
        remaining = &after_marker[end + end_marker.len()..];
        clean.push(' ');
    }
    clean.push_str(remaining);
    Some(clean)
}

/// Plain-text sitemaps contain one absolute HTTP(S) URL per line.
pub fn extract_text_sitemap_urls(body: &str) -> Vec<CrawlUrl> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in body.lines() {
        if out.len() >= 5_000 { break; }
        let raw = line.trim();
        if raw.len() > 2_048 { continue; }
        let lower = raw.to_ascii_lowercase();
        if !lower.starts_with("http://") && !lower.starts_with("https://") { continue; }
        if let Ok(target) = parse_quickscan_target(raw) {
            if is_crawlable_asset(&target.url.path) && seen.insert(target.url.clone()) {
                out.push(target.url);
            }
        }
    }
    out
}

/// Conservatively extract root-relative endpoint paths from JavaScript files (e.g. `"/api/v1/health"`).
pub fn extract_js_paths(base: &CrawlUrl, js: &str) -> Vec<CrawlUrl> {
    extract_js_paths_limited(base, js, 60)
}

/// Extract up to `limit` root-relative endpoint paths from JavaScript.
///
/// Accepts single-quoted, double-quoted and template-literal strings. A template literal may
/// start with one interpolation (`${host}/api/items`), and a path may end at an interpolation
/// (`/api/items/${id}`), in which case the static prefix is used. A query that ends in `=`
/// (`/search?q=` followed by a concatenated or interpolated value) gets the placeholder value
/// `1` so the parameter is visible to later checks. Paths with two or more segments are
/// returned first, because single-segment strings in a bundle are mostly client-side routes.
pub fn extract_js_paths_limited(base: &CrawlUrl, js: &str, limit: usize) -> Vec<CrawlUrl> {
    static JS_PATH_RE: OnceLock<Regex> = OnceLock::new();
    let re = JS_PATH_RE.get_or_init(|| {
        Regex::new(concat!(
            r#"["'`](?:\$\{[^{}`]{1,80}\})?"#,
            r#"(/[A-Za-z0-9._~/-]{1,100})(\?[A-Za-z0-9._~=&%-]{1,80})?"#,
            r#"(?:["'`]|\$\{)"#,
        )).expect("valid js path regex")
    });
    // Enough candidates to rank without holding every string of a large bundle.
    let scan_limit = limit.saturating_mul(8).max(limit);
    let mut deep = Vec::new();
    let mut shallow = Vec::new();
    let mut seen = HashSet::new();
    for caps in re.captures_iter(js) {
        if seen.len() >= scan_limit {
            break;
        }
        let path = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let query = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        if path.starts_with("//") || path.contains("..") {
            continue;
        }
        let path = if path.len() > 1 { path.trim_end_matches('/') } else { path };
        // Skip obvious MIME types / regex-like fragments such as "/json" or "/g"
        if path.len() < 3 || matches!(path, "/g" | "/i" | "/m" | "/gi" | "/ig") {
            continue;
        }
        let raw = if query.ends_with('=') { format!("{path}{query}1") } else { format!("{path}{query}") };
        if let Some(url) = resolve_url(base, &raw) {
            if is_crawlable_asset(&url.path) && seen.insert(url.clone()) {
                if url.path.matches('/').count() >= 2 { deep.push(url); } else { shallow.push(url); }
            }
        }
    }
    deep.extend(shallow);
    deep.truncate(limit);
    deep
}

/// One HTTP call written in a script: the method, the static path, and its query parameter names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct JsEndpointCall {
    pub method: String,
    /// Root-relative path. A path that ended at an interpolation ends in `/{id}`.
    pub path: String,
    pub query_parameters: Vec<String>,
}

/// One part of a call's first argument: a name or interpolation, or literal text.
enum JsArgPiece { Name(String), Text(String) }

/// Read the first argument of a call as `term (+ term)*`, where a term is a name chain or a
/// string or template literal. Anything else ends the argument with an unknown dynamic part.
fn js_call_argument(js: &str, start: usize) -> Option<Vec<JsArgPiece>> {
    let bytes = js.as_bytes();
    let end = (start + 400).min(bytes.len());
    let name_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.');
    let mut pieces = Vec::new();
    let mut i = start;
    loop {
        while i < end && bytes[i].is_ascii_whitespace() { i += 1; }
        if i >= end { return None; }
        match bytes[i] {
            quote @ (b'"' | b'\'' | b'`') => {
                i += 1;
                let mut text = String::new();
                loop {
                    if i >= end { return None; }
                    let b = bytes[i];
                    if b == quote { i += 1; break; }
                    if b == b'\\' || !b.is_ascii() || b == b'\n' { return None; }
                    if quote == b'`' && b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                        let close = bytes[i + 2..end.min(i + 84)].iter().position(|c| *c == b'}')?;
                        let inner = &bytes[i + 2..i + 2 + close];
                        if inner.contains(&b'{') { return None; }
                        if !text.is_empty() { pieces.push(JsArgPiece::Text(std::mem::take(&mut text))); }
                        let chain = inner.iter().all(|c| name_byte(*c)) && !inner.is_empty();
                        pieces.push(JsArgPiece::Name(if chain { String::from_utf8_lossy(inner).into_owned() } else { String::new() }));
                        i += close + 3;
                        continue;
                    }
                    text.push(b as char);
                    i += 1;
                }
                if !text.is_empty() { pieces.push(JsArgPiece::Text(text)); }
            }
            b if b.is_ascii_alphabetic() || b == b'_' || b == b'$' => {
                let from = i;
                while i < end && i - from < 60 && name_byte(bytes[i]) { i += 1; }
                pieces.push(JsArgPiece::Name(js[from..i].to_string()));
            }
            _ => { pieces.push(JsArgPiece::Name(String::new())); return Some(pieces); }
        }
        while i < end && bytes[i].is_ascii_whitespace() { i += 1; }
        match bytes.get(i) {
            Some(b'+') => i += 1,
            Some(b',' | b')') => return Some(pieces),
            _ => { pieces.push(JsArgPiece::Name(String::new())); return Some(pieces); }
        }
    }
}

/// The path most recently assigned to a name before `before`, as in
/// `host = this.hostServer + "/api/Users"`. Only a nearby assignment is trusted.
fn js_assigned_path(js: &str, before: usize, chain: &str, cache: &mut HashMap<String, Option<Regex>>) -> Option<String> {
    let name = chain.rsplit('.').next().unwrap_or("");
    if name.is_empty() || name.len() > 40 { return None; }
    let re = cache.entry(name.to_string()).or_insert_with(|| Regex::new(&format!(
        r#"\b{}\s*=\s*(?:[A-Za-z_$][A-Za-z0-9_$.]{{0,60}}\s*\+\s*)?["'`](?:\$\{{[^{{}}`]{{1,80}}\}})?(/[A-Za-z0-9._~/-]{{1,100}})["'`]\s*[;,}})]"#,
        regex::escape(name))).ok()).as_ref()?;
    let mut from = before.saturating_sub(6_000);
    while !js.is_char_boundary(from) { from += 1; }
    let window = &js[from..before];
    re.captures_iter(window).last().map(|caps| caps[1].trim_end_matches('/').to_string())
}

/// Extract HTTP client calls (`x.get("/path")`, `x.post(host + `/path/${id}/sub`, body)`) from
/// JavaScript without sending anything. The first argument must be literal path text, optionally
/// after one name; a name that was assigned a path nearby (`host = server + "/api/Users"`)
/// contributes that path. Each dynamic part after a `/` becomes `{id}`. The result is an
/// inventory of what the script says it can request, not proof that a route exists.
pub fn extract_js_endpoint_calls(js: &str, limit: usize) -> Vec<JsEndpointCall> {
    static CALL_RE: OnceLock<Regex> = OnceLock::new();
    let re = CALL_RE.get_or_init(|| {
        Regex::new(r#"\.(get|post|put|patch|delete)\s*(?:<[^<>()]{0,80}>)?\("#).expect("valid js endpoint call regex")
    });
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut assigned: HashMap<String, Option<Regex>> = HashMap::new();
    for caps in re.captures_iter(js) {
        if out.len() >= limit { break; }
        let whole = caps.get(0).expect("match");
        let Some(pieces) = js_call_argument(js, whole.end()) else { continue; };
        let literal = pieces.iter().any(|piece| matches!(piece, JsArgPiece::Text(_)));
        let mut target = String::new();
        let mut valid = true;
        for (index, piece) in pieces.iter().enumerate() {
            match piece {
                JsArgPiece::Text(text) => {
                    if target.is_empty() && !text.starts_with('/') { valid = false; break; }
                    target.push_str(text);
                }
                JsArgPiece::Name(chain) if target.is_empty() => {
                    // One leading name: a server prefix, or a field holding the resource path.
                    if index > 0 || chain.is_empty() { valid = false; break; }
                    if !literal && !chain.starts_with("this.") { valid = false; break; }
                    if let Some(base) = js_assigned_path(js, whole.start(), chain, &mut assigned) { target = base; }
                    else if !literal { valid = false; break; }
                }
                JsArgPiece::Name(_) => {
                    if target.ends_with('/') && !target.contains('?') { target.push_str("{id}"); }
                }
            }
        }
        if !valid || target.is_empty() { continue; }
        let (raw_path, query) = match target.split_once('?') { Some((p, q)) => (p, Some(q)), None => (target.as_str(), None) };
        let mut path = raw_path.replace("//", "/");
        if path.len() > 1 { path = path.trim_end_matches('/').to_string(); }
        let path_ok = path.len() >= 2 && path.len() <= 160 && path.starts_with('/') && !path.contains("..")
            && !raw_path.starts_with("//")
            && path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'/' | b'-' | b'{' | b'}'));
        if !path_ok { continue; }
        let query_parameters: Vec<String> = query
            .map(|q| q.split('&')
                .filter_map(|pair| pair.split('=').next())
                .filter(|name| !name.is_empty() && name.len() <= 64
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'%' | b'-')))
                .map(str::to_string).collect())
            .unwrap_or_default();
        let call = JsEndpointCall { method: caps[1].to_ascii_uppercase(), path, query_parameters };
        if seen.insert(call.clone()) { out.push(call); }
    }
    out
}

/// Return one source-map annotation; ambiguous multiple annotations are skipped.
pub fn extract_js_source_map_reference(js: &str) -> Option<&str> {
    static SOURCE_MAP_RE: OnceLock<Regex> = OnceLock::new();
    let re = SOURCE_MAP_RE.get_or_init(|| Regex::new(
        r"(?m)^[ \t]*//[@#][ \t]*sourceMappingURL[ \t]*=[ \t]*([^\s]+)[ \t]*\r?$"
    ).expect("valid source map annotation regex"));
    let mut matches = re.captures_iter(js);
    let first = matches.next()?.get(1)?.as_str();
    if matches.next().is_some() { return None; }
    Some(first)
}

/// Find one external source map advertised by a JavaScript line annotation.
pub fn extract_js_source_map_url(base: &CrawlUrl, js: &str) -> Option<CrawlUrl> {
    let first = extract_js_source_map_reference(js)?;
    if first.len() > 2_048 { return None; }
    let url = resolve_url(base, first)?;
    url.path.to_ascii_lowercase().ends_with(".map").then_some(url)
}

/// Decode an inline JSON source map without sending a network request.
pub fn extract_inline_source_map_js_paths(base: &CrawlUrl, reference: &str) -> Vec<CrawlUrl> {
    let Some((metadata, encoded)) = reference.split_once(',') else { return Vec::new(); };
    if encoded.len() > 700 * 1024 { return Vec::new(); }
    let mut parts = metadata.split(';');
    if !parts.next().is_some_and(|media| media.eq_ignore_ascii_case("data:application/json")) {
        return Vec::new();
    }
    let mut is_base64 = false;
    for part in parts {
        if part.eq_ignore_ascii_case("base64") { is_base64 = true; }
        else if !part.eq_ignore_ascii_case("charset=utf-8") { return Vec::new(); }
    }
    let bytes = if is_base64 {
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(encoded) else { return Vec::new(); };
        bytes
    } else {
        fn hex(byte: u8) -> Option<u8> {
            match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            }
        }
        let raw = encoded.as_bytes();
        let mut bytes = Vec::with_capacity(raw.len().min(512 * 1024));
        let mut index = 0;
        while index < raw.len() {
            if raw[index] == b'%' {
                let (Some(hi), Some(lo)) = (raw.get(index + 1).and_then(|byte| hex(*byte)),
                    raw.get(index + 2).and_then(|byte| hex(*byte))) else { return Vec::new(); };
                bytes.push(hi << 4 | lo);
                index += 3;
            } else {
                bytes.push(raw[index]);
                index += 1;
            }
            if bytes.len() > 512 * 1024 { return Vec::new(); }
        }
        bytes
    };
    extract_source_map_js_paths(base, &bytes)
}

/// Read root-relative endpoint literals from bounded original source embedded in a v3 map.
pub fn extract_source_map_js_paths(base: &CrawlUrl, body: &[u8]) -> Vec<CrawlUrl> {
    if body.len() > 512 * 1024 { return Vec::new(); }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Vec::new();
    };
    if map.get("version").and_then(serde_json::Value::as_u64) != Some(3)
        || !map.get("mappings").is_some_and(serde_json::Value::is_string) {
        return Vec::new();
    }
    let (Some(sources), Some(contents)) = (
        map.get("sources").and_then(serde_json::Value::as_array),
        map.get("sourcesContent").and_then(serde_json::Value::as_array),
    ) else { return Vec::new(); };
    if sources.len() != contents.len() { return Vec::new(); }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (source, content) in sources.iter().zip(contents).take(16) {
        if !source.is_string() { continue; }
        let Some(content) = content.as_str() else { continue; };
        if content.len() > 64 * 1024 { continue; }
        for url in extract_js_paths(base, content) {
            if seen.insert(url.clone()) {
                out.push(url);
                if out.len() >= 60 { return out; }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_endpoint_calls_keep_method_path_and_query_names() {
        let js = concat!(
            "find(e){return this.http.get(`${this.hostServer}/rest/products/search?q=${e}`)}",
            "save(t){return this.http.post(this.hostServer+\"/api/Users/\",t)}",
            "one(id){return this.http.get<Item>(`${this.host}/api/Products/${id}`)}",
            "del(id){return this.http.delete(this.host+'/api/BasketItems/'+id)}",
            "put(id,b){return axios.put(`/api/Feedbacks/${id}`,b)}",
            "again(){return this.http.post(this.hostServer+\"/api/Users/\",{})}",
            "m.get(key);cache.get('name');x.post(url);y.get(`//evil.test/a`);z.get('/a/../b');",
            "// q.patch('/in/comment') is still text to a lexer-free scan\n",
            "class F{host=this.hostServer+`/api/Feedbacks`;find(p){return this.http.get(this.host,{params:p})}",
            "save(e){return this.http.post(this.host+`/`,e)}one(i){return this.http.get(`${this.host}/${i}`)}",
            "sub(i){return this.http.put(`${this.host}/${i}/vote`,{})}}",
            "pay(t,c){return this.http.put(`${this.hostServer}/rest/basket/${t}/coupon/${c}`,{})}",
            "cache.get(this.unknown);m.get(local);y.post(`${fn()}/x`);z.get(`http://other.test/a`);",
        );
        let calls: Vec<(String, String, Vec<String>)> = extract_js_endpoint_calls(js, 50).into_iter()
            .map(|c| (c.method, c.path, c.query_parameters)).collect();
        let s = |v: &str| v.to_string();
        assert_eq!(calls, vec![
            (s("GET"), s("/rest/products/search"), vec![s("q")]),
            (s("POST"), s("/api/Users"), vec![]),
            (s("GET"), s("/api/Products/{id}"), vec![]),
            (s("DELETE"), s("/api/BasketItems/{id}"), vec![]),
            (s("PUT"), s("/api/Feedbacks/{id}"), vec![]),
            (s("PATCH"), s("/in/comment"), vec![]),
            (s("GET"), s("/api/Feedbacks"), vec![]),
            (s("POST"), s("/api/Feedbacks"), vec![]),
            (s("GET"), s("/api/Feedbacks/{id}"), vec![]),
            (s("PUT"), s("/api/Feedbacks/{id}/vote"), vec![]),
            (s("PUT"), s("/rest/basket/{id}/coupon/{id}"), vec![]),
        ]);
        assert_eq!(extract_js_endpoint_calls(js, 2).len(), 2);
    }

    #[test]
    fn js_paths_cover_template_literals_interpolation_and_ranked_limits() {
        let base = parse_quickscan_target("http://shop.test/").unwrap().url;
        let js = concat!(
            "const a=`/login`,b='/about';",
            "get(){return this.http.get(`${this.hostServer}/rest/products/search?q=${e}`)}",
            "save(t){return this.http.post(this.hostServer+`/api/Users`,t)}",
            "one(id){return fetch(`/api/Products/${id}`)}",
            "pw(c){return `/rest/user/change-password?current=`+c}",
            "x=`${a}//evil.test/x`;y=`/a/../b`;z=`/g`;w=\"/api/Users\";",
            "// template text `not a path ${x}` and `/static/logo.png`",
        );
        let found: Vec<String> = extract_js_paths(&base, js).iter().map(|u| u.display_url()).collect();
        assert_eq!(found, [
            "http://shop.test/rest/products/search?q=1",
            "http://shop.test/api/Users",
            "http://shop.test/api/Products",
            "http://shop.test/rest/user/change-password?current=1",
            "http://shop.test/login",
            "http://shop.test/about",
        ]);
        // Deep paths survive a small limit even when shallow routes come first in the file.
        let limited: Vec<String> = extract_js_paths_limited(&base, js, 2).iter().map(|u| u.path.clone()).collect();
        assert_eq!(limited, ["/rest/products/search", "/api/Users"]);
        // The candidate scan is bounded for very large inputs.
        let many: String = (0..5_000).map(|i| format!("`/p{i}/x`,")).collect();
        assert_eq!(extract_js_paths_limited(&base, &many, 200).len(), 200);
    }

    #[test]
    fn parses_bare_domains_ports_and_explicit_urls() {
        let t1 = parse_quickscan_target("Example.COM").unwrap();
        assert_eq!(t1.url.scheme, "https");
        assert_eq!(t1.url.host, "example.com");
        assert_eq!(t1.url.port, 443);
        assert_eq!(t1.url.path, "/");
        assert!(!t1.explicit_scheme);

        let t2 = parse_quickscan_target("127.0.0.1:8080/app?x=1").unwrap();
        assert_eq!(t2.url.scheme, "http");
        assert_eq!(t2.url.host, "127.0.0.1");
        assert_eq!(t2.url.port, 8080);
        assert_eq!(t2.url.path, "/app");
        assert_eq!(t2.url.query, "x=1");

        let t3 = parse_quickscan_target("http://test.local/start#frag").unwrap();
        assert!(t3.explicit_scheme);
        assert_eq!(t3.url.port, 80);
        assert_eq!(t3.url.path, "/start");

        assert!(parse_quickscan_target("javascript:alert(1)").is_err());
        assert!(parse_quickscan_target("user:pass@example.com").is_err());
        assert!(parse_quickscan_target("   ").is_err());
    }

    #[test]
    fn resolves_relative_and_root_links() {
        let base = parse_quickscan_target("https://app.local/docs/guide/index.html").unwrap().url;
        assert_eq!(
            resolve_url(&base, "../api/users?a=1&amp;b=2#top").unwrap().display_url(),
            "https://app.local/docs/api/users?a=1&b=2"
        );
        assert_eq!(
            resolve_url(&base, "/login").unwrap().display_url(),
            "https://app.local/login"
        );
        assert_eq!(
            resolve_url(&base, "//cdn.local/app.js").unwrap().display_url(),
            "https://cdn.local/app.js"
        );
        assert!(resolve_url(&base, "mailto:sec@app.local").is_none());
        assert!(resolve_url(&base, "javascript:void(0)").is_none());
    }

    #[test]
    fn html_meta_refresh_discovers_redirect_urls_with_strict_attributes() {
        let base = parse_quickscan_target("https://app.local/start/index.html").unwrap().url;
        let html = r#"<head>
            <meta content="0; URL=../next?a=1&amp;b=2" http-equiv="ReFrEsH">
            <meta http-equiv='refresh' content='3; url="/quoted"'>
            <meta http-equiv="refresh" content="10">
            <meta name="refresh" content="0;url=/wrong-name">
            <meta data-http-equiv="refresh" content="0;url=/wrong-attribute">
            <meta http-equiv="refresh" content="soon;url=/invalid-delay">
            <meta http-equiv="refresh" content="0;url=javascript:alert(1)">
            <meta http-equiv="refresh" http-equiv="refresh" content="0;url=/duplicate">
        </head>"#;
        let links: Vec<_> = extract_html_links(&base, html)
            .into_iter().map(|url| url.display_url()).collect();
        assert_eq!(links, vec![
            "https://app.local/next?a=1&b=2",
            "https://app.local/quoted",
        ]);
    }

    #[test]
    fn html_base_href_resolves_relative_links_forms_and_refreshes() {
        let base = parse_quickscan_target("https://app.local/start/index.html").unwrap().url;
        let html = r#"<head><base target="_self"><base href="/portal/"><base href="/ignored/">
            <meta http-equiv="refresh" content="0;url=next"></head><body>
            <a href="users?a=1&amp;b=2">Users</a>
            <form action="search" method="GET"><input name="q"></form>
        </body>"#;
        let links: Vec<_> = extract_html_links(&base, html)
            .into_iter().map(|url| url.display_url()).collect();
        assert_eq!(links, vec![
            "https://app.local/portal/users?a=1&b=2",
            "https://app.local/portal/search",
            "https://app.local/portal/search?q=",
            "https://app.local/portal/next",
        ]);
        let external = extract_html_links(&base,
            r#"<base href="https://outside.invalid/area/"><a href="page">Page</a>"#);
        assert_eq!(external[0].display_url(), "https://outside.invalid/area/page");
    }

    #[test]
    fn next_link_headers_resolve_pagination_without_other_relations() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/api/items?page=1").unwrap().url;
        let links = extract_next_link_header_urls(&base,
            "</api/items?page=2>; rel=next; title=\"two, items\", </skip>; rel=prev, <../api/items?page=3>; rel=\"alternate NEXT\", <https://outside.invalid/no>; rel=next");
        let urls: Vec<_> = links.iter().map(CrawlUrl::display_url).collect();
        assert_eq!(urls, [
            "http://127.0.0.1:9000/api/items?page=2",
            "http://127.0.0.1:9000/api/items?page=3",
            "https://outside.invalid/no",
        ]);
        assert!(extract_next_link_header_urls(&base, "</no>; rel=prev, </image.png>; rel=next, <javascript:alert(1)>; rel=next").is_empty());
        assert!(extract_next_link_header_urls(&base, "</no>; rel=prev; rel=next").is_empty());
        assert_eq!(extract_next_link_header_urls(&base, "</api/items?page=2>; rel=next, </api/items?page=2>; rel=next").len(), 1);
    }

    #[test]
    fn service_desc_link_headers_select_machine_readable_descriptions() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/api/").unwrap().url;
        let links = extract_service_desc_link_header_urls(&base,
            "</docs/api.json>; rel=\"service-desc alternate\"; title=\"API, v2\", </skip>; rel=service-doc, <https://other.invalid/spec.json>; rel=service-desc, </docs/api.json>; rel=service-desc");
        let urls: Vec<_> = links.iter().map(CrawlUrl::display_url).collect();
        assert_eq!(urls, ["http://127.0.0.1:9000/docs/api.json", "https://other.invalid/spec.json"]);
        assert!(extract_service_desc_link_header_urls(&base,
            "</skip>; rel=next, </skip>; rel=service-description, <javascript:alert(1)>; rel=service-desc, </image.png>; rel=service-desc").is_empty());
        assert!(extract_service_desc_link_header_urls(&base, "</skip>; rel=service-doc; rel=service-desc").is_empty());
    }

    #[test]
    fn sitemap_link_header_hint_accepts_only_sitemap_shaped_documents() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/start").unwrap().url;
        let links = extract_sitemap_link_header_urls(&base,
            "</custom/catalog.xml>; rel=\"alternate sitemap\", </sitemap-pages.txt>; rel=sitemap, </nested/map.xml.gz>; rel=sitemap, </skip.xml>; rel=next, </feed.json>; rel=sitemap, <javascript:alert(1)>; rel=sitemap, </custom/catalog.xml>; rel=sitemap");
        let urls: Vec<_> = links.iter().map(CrawlUrl::display_url).collect();
        assert_eq!(urls, [
            "http://127.0.0.1:9000/custom/catalog.xml",
            "http://127.0.0.1:9000/sitemap-pages.txt",
            "http://127.0.0.1:9000/nested/map.xml.gz",
        ]);
        assert!(extract_sitemap_link_header_urls(&base,
            "</skip.xml>; rel=next, </duplicate.xml>; rel=next; rel=sitemap").is_empty());
    }

    #[test]
    fn json_next_urls_accept_only_explicit_navigation_values() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/api/items?page=1").unwrap().url;
        let body = br#"{"next":"?page=2","next_url":"/api/items?page=2","links":{"next":{"href":"/api/items?page=3"}},"pagination":{"next":"https://other.invalid/page"},"items":[{"next":"/ignored"}]}"#;
        let urls: Vec<_> = extract_json_next_urls(&base, body).iter().map(CrawlUrl::display_url).collect();
        assert_eq!(urls, [
            "http://127.0.0.1:9000/api/items?page=2",
            "http://127.0.0.1:9000/api/items?page=3",
            "https://other.invalid/page",
        ]);
        assert!(extract_json_next_urls(&base, br#"{"next":"opaque-cursor","links":{"prev":"/skip"},"metadata":{"next":"/skip"}}"#).is_empty());
        assert!(extract_json_next_urls(&base, br#"{"next":"javascript:alert(1)"}"#).is_empty());
        assert!(extract_json_next_urls(&base, br#"{"next":"/image.png"}"#).is_empty());
        assert!(extract_json_next_urls(&base, b"not json").is_empty());
        assert!(extract_json_next_urls(&base, &vec![b' '; 512 * 1024 + 1]).is_empty());
    }

    #[test]
    fn manifest_start_url_resolves_against_manifest_and_stays_on_origin() {
        let base = parse_quickscan_target("https://app.local/assets/app.webmanifest").unwrap().url;
        assert_eq!(extract_manifest_start_url(&base,
            br#"{"name":"App","start_url":"../dashboard?view=main"}"#)
                .unwrap().display_url(), "https://app.local/dashboard?view=main");
        for body in [
            br#"{"start_url":"https://outside.invalid/escape"}"#.as_slice(),
            br#"{"start_url":"javascript:alert(1)"}"#,
            br#"{"start_url":"/image.png"}"#,
            br#"{"start_url":""}"#,
            br#"{"start_url":123}"#,
            br#"{"nested":{"start_url":"/skip"}}"#,
            b"<html>fallback</html>",
        ] {
            assert!(extract_manifest_start_url(&base, body).is_none());
        }
        assert!(extract_manifest_start_url(&base, &vec![b' '; 512 * 1024 + 1]).is_none());
    }

    #[test]
    fn manifest_shortcuts_are_bounded_named_and_same_origin() {
        let base = parse_quickscan_target("https://app.local/assets/app.webmanifest").unwrap().url;
        let body = br#"{"shortcuts":[{"name":"Settings","url":"../settings"},{"name":"Reports","url":"/reports"},{"name":"Duplicate","url":"/reports"},{"name":"External","url":"https://outside.invalid/escape"},{"name":"Image","url":"/icon.png"},{"url":"/unnamed"},{"name":" ","url":"/blank"},{"name":"Invalid","url":123}]}"#;
        let urls: Vec<_> = extract_manifest_shortcut_urls(&base, body).iter()
            .map(CrawlUrl::display_url).collect();
        assert_eq!(urls, ["https://app.local/settings", "https://app.local/reports"]);
        let mut entries = vec![serde_json::json!({"name":"Repeat","url":"/repeat"}); 16];
        entries.push(serde_json::json!({"name":"Too late","url":"/seventeenth"}));
        let capped = serde_json::to_vec(&serde_json::json!({"shortcuts": entries})).unwrap();
        assert_eq!(extract_manifest_shortcut_urls(&base, &capped).len(), 1);
        assert!(extract_manifest_shortcut_urls(&base, b"<html>fallback</html>").is_empty());
        assert!(extract_manifest_shortcut_urls(&base, &vec![b' '; 512 * 1024 + 1]).is_empty());
    }

    #[test]
    fn refresh_response_header_uses_same_url_parser() {
        let base = parse_quickscan_target("https://app.local/start/").unwrap().url;
        assert_eq!(
            extract_refresh_header_url(&base, "0; URL=../next?a=1&amp;b=2")
                .unwrap().display_url(),
            "https://app.local/next?a=1&b=2"
        );
        assert!(extract_refresh_header_url(&base, "0").is_none());
        assert!(extract_refresh_header_url(&base, "soon;url=/skip").is_none());
        assert!(extract_refresh_header_url(&base, "0;url=javascript:alert(1)").is_none());
        assert!(extract_refresh_header_url(&base, "0;url=/image.png").is_none());
    }

    #[test]
    fn extracts_html_robots_sitemap_and_js_endpoints() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/").unwrap().url;
        let html = r#"
            <a href="/about">About</a>
            <a href="contact?ref=home">Contact</a>
            <form action="/login" method="POST"></form>
            <form action="/search" method="GET"><input name="q"></form>
            <form action="/private" method="GET"><input name="pw" type="password"></form>
            <form action="/upload" method="GET"><input type=file name="upload"></form>
            <script src="/static/app.js"></script>
            <img src="/logo.png" />
            <link rel="stylesheet" href="/site.css" />
            <a href="https://external.example/escape">Out</a>
        "#;
        let links = extract_html_links(&base, html);
        let urls: Vec<String> = links.iter().map(|u| u.display_url()).collect();
        assert!(urls.contains(&"http://127.0.0.1:9000/about".to_string()));
        assert!(urls.contains(&"http://127.0.0.1:9000/contact?ref=home".to_string()));
        assert!(!urls.contains(&"http://127.0.0.1:9000/login".to_string()));
        assert!(urls.contains(&"http://127.0.0.1:9000/search".to_string()));
        assert!(!urls.contains(&"http://127.0.0.1:9000/private".to_string()));
        assert!(!urls.contains(&"http://127.0.0.1:9000/upload".to_string()));
        assert!(urls.contains(&"http://127.0.0.1:9000/static/app.js".to_string()));
        assert!(!urls.iter().any(|u| u.ends_with(".png") || u.ends_with(".css")));
        assert!(is_crawlable_asset("/nested/sitemap.xml.gz"));
        assert!(!is_crawlable_asset("/private/archive.gz"));

        let robots = "User-agent: *\nDisallow: /admin/\nAllow: /public/info\nSitemap: /sitemap.xml\n";
        let r_urls: Vec<String> = extract_robots_urls(&base, robots)
            .iter()
            .map(|u| u.display_url())
            .collect();
        assert!(r_urls.contains(&"http://127.0.0.1:9000/admin/".to_string()));
        assert!(r_urls.contains(&"http://127.0.0.1:9000/public/info".to_string()));
        assert!(r_urls.contains(&"http://127.0.0.1:9000/sitemap.xml".to_string()));

        let xml = "<urlset><url><loc>http://127.0.0.1:9000/hidden</loc></url></urlset>";
        let x_urls: Vec<String> = extract_sitemap_xml_urls(&base, xml)
            .iter()
            .map(|u| u.display_url())
            .collect();
        assert_eq!(x_urls, vec!["http://127.0.0.1:9000/hidden".to_string()]);

        let js = r#"fetch("/api/v1/status").then(() => "/api/v1/items?limit=10");"#;
        let j_urls: Vec<String> = extract_js_paths(&base, js)
            .iter()
            .map(|u| u.display_url())
            .collect();
        assert!(j_urls.contains(&"http://127.0.0.1:9000/api/v1/status".to_string()));
        assert!(j_urls.contains(&"http://127.0.0.1:9000/api/v1/items?limit=10".to_string()));
    }

    #[test]
    fn static_html_extracts_bounded_inline_script_paths_not_data_blocks() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/start").unwrap().url;
        let html = r#"<html><body>
            <script>fetch('/api/inline-one')</script>
            <script type="module">fetch('/api/inline-two?view=1')</script>
            <script type="text/javascript; charset=utf-8">fetch('/api/inline-three')</script>
            <script type="application/json">{"endpoint":"/api/data-only"}</script>
            <script src="/external.js">fetch('/api/external-body')</script>
            <script type="importmap">{"imports":{"x":"/api/import-map"}}</script>
        </body></html>"#;
        let urls: Vec<_> = extract_html_links_with_inline_scripts(&base, html).into_iter().map(|url| url.display_url()).collect();
        for path in ["/api/inline-one", "/api/inline-two?view=1", "/api/inline-three", "/external.js"] {
            assert!(urls.contains(&format!("http://127.0.0.1:9000{path}")), "{urls:?}");
        }
        for path in ["/api/data-only", "/api/external-body", "/api/import-map"] {
            assert!(!urls.contains(&format!("http://127.0.0.1:9000{path}")), "{urls:?}");
        }
        let browser_urls: Vec<_> = extract_html_links(&base, html).into_iter().map(|url| url.display_url()).collect();
        assert!(!browser_urls.contains(&"http://127.0.0.1:9000/api/inline-one".to_string()));
    }

    #[test]
    fn static_html_discovers_only_htmx_get_targets() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/home").unwrap().url;
        let html = r#"<html><head><base href="/ui/"></head><body>
            <button hx-get="partials/orders?view=1&amp;sort=asc">Orders</button>
            <div data-hx-get='/partials/data'>Data</div>
            <button hx-get='/preferred' data-hx-get='/ignored'>Preferred</button>
            <button hx-post='/mutate'>Mutate</button>
            <button data-hx-delete='/delete'>Delete</button>
            <button hx-get='/disabled' disabled>Disabled</button>
            <button title="hx-get=/fake">Fake</button>
            <button hx-get='/orders/{id}'>Template</button>
        </body></html>"#;
        let urls: Vec<_> = extract_html_links_with_inline_scripts(&base, html)
            .iter().map(CrawlUrl::display_url).collect();
        for path in ["/ui/partials/orders?view=1&sort=asc", "/partials/data", "/preferred"] {
            assert!(urls.contains(&format!("http://127.0.0.1:9000{path}")), "{urls:?}");
        }
        for path in ["/ignored", "/mutate", "/delete", "/disabled", "/fake", "/orders/{id}"] {
            assert!(!urls.contains(&format!("http://127.0.0.1:9000{path}")), "{urls:?}");
        }
        let browser_urls: Vec<_> = extract_html_links(&base, html)
            .iter().map(CrawlUrl::display_url).collect();
        assert!(!browser_urls.contains(&"http://127.0.0.1:9000/partials/data".to_string()));
    }

    #[test]
    fn openapi_get_paths_use_same_origin_server_and_skip_templated_or_mutating_routes() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/openapi.json").unwrap().url;
        let spec = br##"{"openapi":"3.1.0","servers":[{"url":"https://other.invalid/api"},{"url":"/api"}],"paths":{"/items":{"get":{},"post":{}},"/items/{id}":{"get":{}},"/write":{"post":{}},"/override":{"servers":[{"url":"https://other.invalid"}],"get":{}},"/operation-override":{"get":{"servers":[{"url":"https://other.invalid"}]}},"/by-ref":{"$ref":"#/paths/~1items","get":{}},"/../escape":{"get":{}}}}"##;
        let urls: Vec<_> = extract_openapi_get_urls(&base, spec).into_iter().map(|url| url.display_url()).collect();
        assert_eq!(urls, vec!["http://127.0.0.1:9000/api/items"]);
        assert!(extract_openapi_get_urls(&base, br#"{"openapi":"3.0.0","servers":[{"url":"https://other.invalid"}],"paths":{"/items":{"get":{}}}}"#).is_empty());
        assert!(extract_openapi_get_urls(&base, br#"{"paths":{"/items":{"get":{}}}}"#).is_empty());
        assert!(extract_openapi_get_urls(&base, b"<html>not a spec</html>").is_empty());
    }

    #[test]
    fn swagger_two_get_paths_require_same_origin_and_concrete_base_path() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/swagger.json").unwrap().url;
        let spec = br##"{"swagger":"2.0","host":"127.0.0.1:9000","schemes":["https","http"],"basePath":"/api/v2","paths":{"/items":{"get":{},"post":{}},"/items/{id}":{"get":{}},"/write":{"post":{}},"/by-ref":{"$ref":"#/paths/~1items","get":{}},"/../escape":{"get":{}}}}"##;
        let urls: Vec<_> = extract_openapi_get_urls(&base, spec).into_iter().map(|url| url.display_url()).collect();
        assert_eq!(urls, vec!["http://127.0.0.1:9000/api/v2/items"]);
        for invalid in [
            r#"{"swagger":"2.0","host":"other.invalid","paths":{"/items":{"get":{}}}}"#,
            r#"{"swagger":"2.0","host":"127.0.0.1","paths":{"/items":{"get":{}}}}"#,
            r#"{"swagger":"2.0","schemes":["https"],"paths":{"/items":{"get":{}}}}"#,
            r#"{"swagger":"2.0","basePath":"/api/{version}","paths":{"/items":{"get":{}}}}"#,
            r#"{"swagger":"2.0","basePath":"//other.invalid","paths":{"/items":{"get":{}}}}"#,
            r#"{"swagger":"2.0","paths":{"/write":{"post":{}}}}"#,
            r#"{"swagger":"1.2","paths":{"/items":{"get":{}}}}"#,
        ] {
            assert!(extract_openapi_get_urls(&base, invalid.as_bytes()).is_empty(), "{invalid}");
        }
        assert!(extract_openapi_get_urls(&base, b"<html>sign in</html>").is_empty());
    }

    #[test]
    fn static_html_discovers_only_safe_get_submitter_override_actions() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/root").unwrap().url;
        let html = r#"<html><body>
          <form method="POST" action="/write">
            <button type="submit" formaction="/read" formmethod="GET">Read</button>
            <button type="submit" formaction="/write-other">Write</button>
            <button type="submit" formmethod="GET" formaction="/disabled" disabled>Disabled</button>
            <input type="image" formaction="/image-read" formmethod="GET">
          </form>
          <form method="GET" action="/search">
            <button type="submit" formaction="/alternate">Alternate</button>
            <button type="submit" formaction="/mutate" formmethod="POST">Mutate</button>
            <button type="button" formaction="/generic">Generic</button>
          </form>
          <form method="POST" action="/secret"><input type="password">
            <button formmethod="GET" formaction="/skip-secret">Skip</button>
          </form>
        </body></html>"#;
        let urls: Vec<_> = extract_html_links(&base, html).into_iter().map(|url| url.display_url()).collect();
        for path in ["/read", "/image-read", "/search", "/alternate"] {
            assert!(urls.iter().any(|url| url == &format!("http://127.0.0.1:9000{path}")),
                "{path}: {urls:?}");
        }
        for path in ["/write", "/write-other", "/disabled", "/mutate", "/generic", "/secret", "/skip-secret"] {
            assert!(!urls.iter().any(|url| url == &format!("http://127.0.0.1:9000{path}")),
                "{path}: {urls:?}");
        }
    }

    #[test]
    fn static_html_serializes_bounded_default_get_inputs() {
        let base = parse_quickscan_target("https://app.local/start").unwrap().url;
        let html = r#"<form method="GET" action="/search?stale=1">
            <input type="search" name="q" value="red &amp; blue">
            <input type="hidden" name="lang" value="en us">
            <input type="text" name="tag" value="one">
            <input type="text" name="tag" value="two">
            <input type="text" name="ignored" disabled value="secret">
            <button formaction="/alternate">Go</button>
          </form>
          <form method="POST" action="/write">
            <input name="view" value="summary">
            <button formmethod="GET" formaction="/read">Read</button>
          </form>
          <form method="GET" action="/unsupported">
            <input name="q" value="partial"><textarea name="sort" wrap="hard">recent</textarea>
          </form>
          <form method="GET" action="/invalid">
            <input name="q" required>
          </form>"#;
        let urls: Vec<_> = extract_html_links(&base, html).into_iter()
            .map(|url| url.display_url()).collect();
        let query = "q=red+%26+blue&lang=en+us&tag=one&tag=two";
        for expected in [
            format!("https://app.local/search?{query}"),
            format!("https://app.local/alternate?{query}"),
            "https://app.local/read?view=summary".into(),
        ] {
            assert!(urls.contains(&expected), "{expected}: {urls:?}");
        }
        assert!(urls.contains(&"https://app.local/search?stale=1".to_string()));
        assert!(urls.contains(&"https://app.local/unsupported".to_string()));
        assert!(urls.contains(&"https://app.local/invalid".to_string()));
        assert!(!urls.iter().any(|url| url.contains("ignored") || url.contains("partial")
            || url.contains("/write?") || url.contains("/invalid?")), "{urls:?}");
    }

    #[test]
    fn static_html_serializes_named_get_submitter_values_and_image_coordinates() {
        let base = parse_quickscan_target("https://app.local/start").unwrap().url;
        let html = r#"<form method="GET" action="/actions">
            <input name="view" value="summary">
            <button name="mode" value="one">One</button>
            <button name="mode" value="two">Two</button>
            <input type="submit" name="mode" value="three">
            <input type="image" name="point" formaction="/image">
            <button name="skip" value="no" type="button">No</button>
          </form>
          <form method="POST" action="/write">
            <button name="mode" value="read" formmethod="GET" formaction="/read">Read</button>
          </form>"#;
        let urls: Vec<_> = extract_html_links(&base, html).into_iter()
            .map(|url| url.display_url()).collect();
        for expected in [
            "https://app.local/actions?view=summary&mode=one",
            "https://app.local/actions?view=summary&mode=two",
            "https://app.local/actions?view=summary&mode=three",
            "https://app.local/image?view=summary&point.x=0&point.y=0",
            "https://app.local/read?mode=read",
        ] {
            assert!(urls.contains(&expected.to_string()), "{expected}: {urls:?}");
        }
        assert!(!urls.iter().any(|url| url.contains("skip=no") || url.contains("/write?")),
            "{urls:?}");
    }

    #[test]
    fn static_html_get_forms_include_only_checked_choice_controls() {
        let base = parse_quickscan_target("https://app.local/start").unwrap().url;
        let html = r#"<form method="GET" action="/filter">
            <input type="checkbox" name="tag" value="red" checked>
            <input type="checkbox" name="tag" value="blue">
            <input type="radio" name="sort" value="recent" checked="false">
            <input type="radio" name="sort" value="old">
            <input type="checkbox" name="notify" checked>
            <input type="checkbox" name="skip" value="x" checked disabled>
            <input type="text" name="note" value="looks disabled required checked">
          </form>
          <form method="GET" action="/blocked">
            <input type="checkbox" name="agree" required>
          </form>"#;
        let urls: Vec<_> = extract_html_links(&base, html).into_iter()
            .map(|url| url.display_url()).collect();
        assert!(urls.contains(&"https://app.local/filter?tag=red&sort=recent&notify=on&note=looks+disabled+required+checked".to_string()), "{urls:?}");
        assert!(urls.contains(&"https://app.local/blocked".to_string()));
        assert!(!urls.iter().any(|url| url.contains("tag=blue") || url.contains("sort=old")
            || url.contains("skip=x") || url.contains("/blocked?")), "{urls:?}");
    }

    #[test]
    fn static_html_get_forms_serialize_selected_options_in_control_order() {
        let base = parse_quickscan_target("https://app.local/start").unwrap().url;
        let html = r#"<form method="GET" action="/browse">
            <input name="q" value="red">
            <select name="category"><option value="all">All</option>
              <option value="books" selected>Books</option></select>
            <input name="page" value="1">
            <select name="tag" multiple><option value="a" selected>A</option>
              <option value="b">B</option><option value="x" selected disabled>X</option>
              <option value="c" selected>C</option></select>
          </form>
          <form method="GET" action="/defaults">
            <select name="view"><option value="grid">Grid<option value="list">List</select>
            <select name="label"><option>  Deep   Blue  </option></select>
            <select name="skip" disabled><option value="x">X</option></select>
          </form>
          <form method="GET" action="/required">
            <select name="category" required><option value="" selected>Choose</option>
              <option value="ok">OK</option></select>
          </form>
          <form method="GET" action="/grouped">
            <select name="category"><optgroup label="group"><option value="x">X</option></optgroup></select>
          </form>
          <form method="GET" action="/disabled-picked">
            <select name="category"><option value="bad" selected disabled>Bad</option>
              <option value="good">Good</option></select>
          </form>
          <form method="GET" action="/unclosed">
            <input name="q" value="partial"><select name="category"><option value="x">X
          </form>"#;
        let urls: Vec<_> = extract_html_links(&base, html).into_iter()
            .map(|url| url.display_url()).collect();
        assert!(urls.contains(&"https://app.local/browse?q=red&category=books&page=1&tag=a&tag=c".to_string()), "{urls:?}");
        assert!(urls.contains(&"https://app.local/defaults?view=grid&label=Deep+Blue".to_string()), "{urls:?}");
        for path in ["/required", "/grouped", "/disabled-picked", "/unclosed"] {
            assert!(urls.contains(&format!("https://app.local{path}")), "{urls:?}");
            assert!(!urls.iter().any(|url| url.starts_with(&format!("https://app.local{path}?"))),
                "{urls:?}");
        }
    }

    #[test]
    fn static_html_get_forms_serialize_bounded_textarea_defaults() {
        let base = parse_quickscan_target("https://app.local/start").unwrap().url;
        let html = "<form method=GET action=/note><input name=page value=1>\
            <textarea name=comment>\nHello &amp; world\nnext</textarea>\
            <input name=mode value=full><textarea name=skip disabled>private</textarea></form>\
            <form method=GET action=/invalid><input name=q value=partial>\
            <textarea name=comment required></textarea></form>\
            <form method=GET action=/hard><textarea name=comment wrap=hard>text</textarea></form>\
            <form method=GET action=/unclosed><input name=q value=partial>\
            <textarea name=comment>text</form>";
        let urls: Vec<_> = extract_html_links(&base, html).into_iter()
            .map(|url| url.display_url()).collect();
        assert!(urls.contains(&"https://app.local/note?page=1&comment=Hello+%26+world%0D%0Anext&mode=full".to_string()), "{urls:?}");
        for path in ["/invalid", "/hard", "/unclosed"] {
            assert!(urls.contains(&format!("https://app.local{path}")), "{urls:?}");
            assert!(!urls.iter().any(|url| url.starts_with(&format!("https://app.local{path}?"))),
                "{urls:?}");
        }
    }

    #[test]
    fn static_get_forms_without_actions_submit_to_document_not_base_href() {
        let document = parse_quickscan_target("https://app.local/start?page=old").unwrap().url;
        let html = r#"<base href="https://assets.invalid/forms/">
          <form method="GET"><input name="section" value="one"></form>
          <form method="GET" action=""><input name="section" value="two"></form>
          <form method="POST"><input name="section" value="three">
            <button formmethod="GET" formaction="">Read</button></form>
          <form method="GET" action="relative"><input name="section" value="four"></form>"#;
        let urls: Vec<_> = extract_html_links(&document, html).into_iter()
            .map(|url| url.display_url()).collect();
        for expected in ["https://app.local/start?section=one",
            "https://app.local/start?section=two", "https://app.local/start?section=three",
            "https://assets.invalid/forms/relative?section=four"] {
            assert!(urls.contains(&expected.to_string()), "{expected}: {urls:?}");
        }
        assert!(!urls.iter().any(|url| url.starts_with("https://assets.invalid/forms/?")),
            "{urls:?}");
    }

    #[test]
    fn sitemap_parser_keeps_locations_past_old_two_hundred_entry_limit() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/sitemap.xml").unwrap().url;
        let xml = format!("<urlset>{}</urlset>", (0..260)
            .map(|n| format!("<url><loc>/entry/{n}</loc></url>"))
            .collect::<String>());
        let urls = extract_sitemap_xml_urls(&base, &xml);
        assert_eq!(urls.len(), 260);
        assert_eq!(urls[259].path, "/entry/259");
    }

    #[test]
    fn sitemap_parser_follows_namespaced_locations_and_decodes_query_separators() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/sitemap.xml").unwrap().url;
        let xml = r#"<sm:urlset xmlns:sm="http://www.sitemaps.org/schemas/sitemap/0.9"
            xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">
            <sm:url><sm:loc>/search?one=1&amp;two=2</sm:loc></sm:url>
            <sm:url><image:loc>/extension-without-image-suffix</image:loc></sm:url>
            <sm:url><sm:loc>/mismatched</image:loc></sm:url>
            <sm:url><sm:location>/not-a-location</sm:location></sm:url>
            <sm:url><loc>/plain</loc></sm:url>
        </sm:urlset>"#;
        let urls = extract_sitemap_xml_urls(&base, xml);
        assert_eq!(urls.iter().map(CrawlUrl::display_url).collect::<Vec<_>>(), vec![
            "http://127.0.0.1:9000/search?one=1&two=2",
            "http://127.0.0.1:9000/plain",
        ]);
    }

    #[test]
    fn sitemap_parser_requires_a_complete_sitemap_root() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/sitemap.xml").unwrap().url;
        let valid = "\u{feff}<?xml version=\"1.0\"?>\n<!-- generated -->\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\"><url><loc>/valid</loc></url></urlset>";
        assert_eq!(extract_sitemap_xml_urls(&base, valid)[0].path, "/valid");
        let index = "<sm:sitemapindex xmlns:sm=\"http://www.sitemaps.org/schemas/sitemap/0.9\"><sm:sitemap><sm:loc>/child.xml</sm:loc></sm:sitemap></sm:sitemapindex>";
        assert_eq!(extract_sitemap_xml_urls(&base, index)[0].path, "/child.xml");
        for invalid in [
            "<html><body><loc>/phantom</loc></body></html>",
            "<feed><loc>/phantom</loc></feed>",
            "<urlset xmlns=\"http://unrelated.invalid/ns\"><url><loc>/phantom</loc></url></urlset>",
            "<sm:urlset><sm:loc>/phantom</sm:loc></sm:urlset>",
            "<urlset><url><loc>/phantom</loc></url>",
            "<urlset><url><loc>/phantom</loc></url></urlset><html>fallback</html>",
        ] {
            assert!(extract_sitemap_xml_urls(&base, invalid).is_empty(), "{invalid}");
        }
    }

    #[test]
    fn sitemap_parser_ignores_comment_and_cdata_locations() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/sitemap.xml").unwrap().url;
        let xml = "<urlset><url><loc>/real</loc></url><!-- <url><loc>/comment-only</loc></url> --><![CDATA[<url><loc>/cdata-only</loc></url>]]></urlset>";
        let urls = extract_sitemap_xml_urls(&base, xml);
        assert_eq!(urls.iter().map(|url| url.path.as_str()).collect::<Vec<_>>(), vec!["/real"]);
        let fake_namespace = "<urlset><!-- xmlns:fake='http://www.sitemaps.org/schemas/sitemap/0.9' --><fake:loc>/fake-prefix</fake:loc></urlset>";
        assert!(extract_sitemap_xml_urls(&base, fake_namespace).is_empty());
        assert!(extract_sitemap_xml_urls(&base, "<urlset><!-- <loc>/unterminated</loc></urlset>").is_empty());
    }

    #[test]
    fn source_map_annotation_and_embedded_sources_reveal_bounded_paths() {
        let script = parse_quickscan_target("http://127.0.0.1:9000/static/app.js").unwrap().url;
        let annotated = "console.log('ready');\r\n//# sourceMappingURL=app.js.map\r\n";
        let map = extract_js_source_map_url(&script, annotated).unwrap();
        assert_eq!(map.path, "/static/app.js.map");
        assert!(is_crawlable_asset(&map.path));
        assert!(extract_js_source_map_url(&script, "const note = 'sourceMappingURL=app.js.map';").is_none());
        assert!(extract_js_source_map_url(&script, "//# sourceMappingURL=data:application/json,{}").is_none());
        assert!(extract_js_source_map_url(&script, "//# sourceMappingURL=one.map\n//# sourceMappingURL=two.map").is_none());
        let body = br#"{"version":3,"mappings":"","sources":["src/app.ts","src/other.ts"],"sourcesContent":["fetch('/api/hidden'); fetch('https://other.invalid/no')","fetch('/api/hidden'); fetch('/api/next')"]}"#;
        let urls = extract_source_map_js_paths(&map, body);
        assert_eq!(urls.iter().map(|url| url.path.as_str()).collect::<Vec<_>>(), vec!["/api/hidden", "/api/next"]);
        let wrong_version = String::from_utf8_lossy(body).replacen("\"version\":3", "\"version\":2", 1);
        assert!(extract_source_map_js_paths(&map, wrong_version.as_bytes()).is_empty());
        assert!(extract_source_map_js_paths(&map, br#"{"version":3,"sources":["src/app.ts"],"sourcesContent":["fetch('/api/hidden')"]}"#).is_empty());
        assert!(extract_source_map_js_paths(&map, &vec![b' '; 512 * 1024 + 1]).is_empty());
    }

    #[test]
    fn inline_source_map_data_uri_reveals_paths_without_fetching_a_map() {
        use base64::Engine;
        let script = parse_quickscan_target("http://127.0.0.1:9000/static/inline.js").unwrap().url;
        let map = br#"{"version":3,"mappings":"","sources":["src/inline.ts"],"sourcesContent":["fetch('/api/from-inline-map')"]}"#;
        let encoded = base64::engine::general_purpose::STANDARD.encode(map);
        let reference = format!("data:application/json;charset=utf-8;base64,{encoded}");
        let annotation = format!("console.log('ready');\n//# sourceMappingURL={reference}\n");
        let extracted = extract_js_source_map_reference(&annotation).unwrap();
        assert_eq!(extract_inline_source_map_js_paths(&script, extracted).iter()
            .map(|url| url.path.as_str()).collect::<Vec<_>>(), vec!["/api/from-inline-map"]);
        assert!(extract_js_source_map_url(&script, &annotation).is_none());
        assert!(extract_inline_source_map_js_paths(&script, &reference.replace("application/json", "text/html")).is_empty());
        assert!(extract_inline_source_map_js_paths(&script, "data:application/json;base64,not-base64!").is_empty());
        assert!(extract_inline_source_map_js_paths(&script, &format!("data:application/json;base64,{}", "A".repeat(700 * 1024 + 1))).is_empty());
        assert!(extract_js_source_map_reference(&format!("{annotation}//# sourceMappingURL=other.map\n")).is_none());
    }

    #[test]
    fn percent_encoded_inline_source_map_reveals_paths_without_form_decoding() {
        let script = parse_quickscan_target("http://127.0.0.1:9000/static/percent.js").unwrap().url;
        let body = br#"{"version":3,"mappings":"","sources":["src/percent.ts"],"sourcesContent":["fetch('/api/from-percent-map')"]}"#;
        let payload = body.iter().map(|byte| format!("%{byte:02X}")).collect::<String>();
        let reference = format!("data:application/json;charset=utf-8,{payload}");
        assert_eq!(extract_inline_source_map_js_paths(&script, &reference).iter()
            .map(|url| url.path.as_str()).collect::<Vec<_>>(), vec!["/api/from-percent-map"]);
        assert!(extract_inline_source_map_js_paths(&script, "data:application/json,%7B%ZZ").is_empty());
        assert!(extract_inline_source_map_js_paths(&script, "data:application/json,%7B%").is_empty());
        assert!(extract_inline_source_map_js_paths(&script, "data:application/json,%7B%22version%22%3A2%7D").is_empty());
        assert!(extract_inline_source_map_js_paths(&script, &format!("data:application/json,{}", "%20".repeat(250_000))).is_empty());
    }

    #[test]
    fn sitemap_parser_discovers_xhtml_alternates_without_other_extension_links() {
        let base = parse_quickscan_target("http://127.0.0.1:9000/sitemap.xml").unwrap().url;
        let xml = r#"<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"
            xmlns:xhtml="http://www.w3.org/1999/xhtml"
            xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">
            <url><loc>/home</loc>
                <xhtml:link hreflang="fr" href="/fr?one=1&amp;two=2" rel="alternate"/>
                <xhtml:link rel='alternate' href='/es' hreflang='es'/>
                <xhtml:link rel="canonical" href="/not-alternate"/>
                <image:link rel="alternate" href="/not-xhtml"/>
                <xhtml:link rel="alternate" rel="alternate" href="/duplicate-rel"/>
            </url>
        </urlset>"#;
        let urls = extract_sitemap_xml_urls(&base, xml);
        assert_eq!(urls.iter().map(CrawlUrl::display_url).collect::<Vec<_>>(), vec![
            "http://127.0.0.1:9000/home",
            "http://127.0.0.1:9000/fr?one=1&two=2",
            "http://127.0.0.1:9000/es",
        ]);
    }

    #[test]
    fn text_sitemap_keeps_absolute_urls_without_decoding_raw_queries() {
        let body = "http://site.test/one?a=1&b=2\r\nhttps://site.test/two\nhttp://site.test/one?a=1&b=2\n/relative\nftp://site.test/skip\nhttp://site.test/image.png\n";
        let urls = extract_text_sitemap_urls(body);
        assert_eq!(urls.iter().map(CrawlUrl::display_url).collect::<Vec<_>>(), vec![
            "http://site.test/one?a=1&b=2",
            "https://site.test/two",
        ]);
    }
}
