use crate::http::{
    find_header_end, recalculate_content_length_with_trace, split_raw_lines,
};
use crate::inspector::{
    apply_span_edit, inspect_http_message, NewlineMode, SpanEditRequest,
};
use crate::routing::host_glob_matches;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SECRET_REDACTED: &str = "<REDACTED>";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvVar {
    pub key: String,
    pub value: String,
    #[serde(default)]
    pub is_secret: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentProfile {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Lower number = higher precedence when multiple environments define the same key.
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default)]
    pub vars: Vec<EnvVar>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CookieEntry {
    pub name: String,
    pub value: String,
    pub domain: String,
    #[serde(default = "default_root_path")]
    pub path: String,
    #[serde(default)]
    pub secure: bool,
    #[serde(default)]
    pub http_only: bool,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CookieJar {
    #[serde(default)]
    pub cookies: Vec<CookieEntry>,
}

impl CookieJar {
    /// Parse a `Set-Cookie` header value and store/update/expire the cookie in this jar.
    pub fn ingest_set_cookie(
        &mut self,
        header_val: &str,
        req_host: &str,
        req_path: &str,
        now_ms: i64,
    ) -> Option<String> {
        let mut parts = header_val.split(';');
        let first = parts.next()?.trim();
        let (name_raw, val_raw) = first.split_once('=')?;
        let name = name_raw.trim().to_string();
        if name.is_empty() {
            return None;
        }
        let value = val_raw.trim().to_string();

        let mut domain = req_host.trim().to_ascii_lowercase();
        let mut path = if req_path.starts_with('/') {
            match req_path.rfind('/') {
                Some(0) | None => "/".to_string(),
                Some(idx) => req_path[..idx].to_string(),
            }
        } else {
            "/".to_string()
        };
        let mut secure = false;
        let mut http_only = false;
        let mut expires_at_ms: Option<i64> = None;

        for attr in parts {
            let trimmed = attr.trim();
            if trimmed.eq_ignore_ascii_case("secure") {
                secure = true;
            } else if trimmed.eq_ignore_ascii_case("httponly") {
                http_only = true;
            } else if let Some((k, v)) = trimmed.split_once('=') {
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim();
                match kl.as_str() {
                    "domain" => {
                        let d = vt.trim_start_matches('.').to_ascii_lowercase();
                        if !d.is_empty() {
                            domain = d;
                        }
                    }
                    "path" => {
                        if !vt.is_empty() {
                            path = vt.to_string();
                        }
                    }
                    "max-age" => {
                        if let Ok(secs) = vt.parse::<i64>() {
                            expires_at_ms = Some(now_ms.saturating_add(secs.saturating_mul(1000)));
                        }
                    }
                    _ => {}
                }
            }
        }

        // Remove any prior matching cookie entry
        self.cookies.retain(|c| {
            !(c.name == name && c.domain.eq_ignore_ascii_case(&domain) && c.path == path)
        });

        // Expire immediately if Max-Age <= 0 or empty value with past expiry
        if let Some(exp) = expires_at_ms {
            if exp <= now_ms {
                return Some(format!("cookie.expire:{name}"));
            }
        }

        self.cookies.push(CookieEntry {
            name: name.clone(),
            value,
            domain,
            path,
            secure,
            http_only,
            expires_at_ms,
        });
        Some(format!("cookie.set:{name}"))
    }

    /// Return all non-expired cookies applicable to `(host, path, is_tls)`.
    pub fn matching_cookies(
        &self,
        host: &str,
        path: &str,
        is_tls: bool,
        now_ms: i64,
    ) -> Vec<&CookieEntry> {
        let host_l = host.trim().to_ascii_lowercase();
        let req_path = if path.is_empty() { "/" } else { path };
        self.cookies
            .iter()
            .filter(|c| {
                if let Some(exp) = c.expires_at_ms {
                    if exp <= now_ms {
                        return false;
                    }
                }
                if c.secure && !is_tls {
                    return false;
                }
                let dom = c.domain.trim_start_matches('.').to_ascii_lowercase();
                let domain_ok = host_l == dom || host_l.ends_with(&format!(".{dom}"));
                let path_ok = req_path.starts_with(&c.path);
                domain_ok && path_ok
            })
            .collect()
    }

    pub fn set_cookie(&mut self, name: impl Into<String>, value: impl Into<String>, domain: impl Into<String>) {
        let n = name.into();
        let d = domain.into().to_ascii_lowercase();
        self.cookies.retain(|c| !(c.name == n && c.domain == d));
        self.cookies.push(CookieEntry {
            name: n,
            value: value.into(),
            domain: d,
            path: "/".to_string(),
            secure: false,
            http_only: false,
            expires_at_ms: None,
        });
    }

    pub fn get_value(&self, name: &str) -> Option<&str> {
        self.cookies
            .iter()
            .find(|c| c.name == name)
            .map(|c| c.value.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthHeaderSpec {
    pub name: String,
    /// Value template supporting `{{var}}` interpolation (e.g. `Bearer {{access_token}}`).
    pub value_template: String,
    #[serde(default = "default_true")]
    pub is_secret: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub cookie_jar: CookieJar,
    #[serde(default)]
    pub vars: Vec<EnvVar>,
    #[serde(default)]
    pub auth_headers: Vec<AuthHeaderSpec>,
}

impl SessionProfile {
    pub fn set_var(&mut self, key: impl Into<String>, value: impl Into<String>, is_secret: bool) {
        let k = key.into();
        if let Some(existing) = self.vars.iter_mut().find(|v| v.key == k) {
            existing.value = value.into();
            existing.is_secret = is_secret;
        } else {
            self.vars.push(EnvVar {
                key: k,
                value: value.into(),
                is_secret,
            });
        }
    }

    pub fn redacted(&self) -> Self {
        let mut copy = self.clone();
        for v in &mut copy.vars {
            if v.is_secret && !v.value.is_empty() {
                v.value = SECRET_REDACTED.to_string();
            }
        }
        for c in &mut copy.cookie_jar.cookies {
            if !c.value.is_empty() {
                c.value = SECRET_REDACTED.to_string();
            }
        }
        copy
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExtractorSource {
    ResponseHeader { name: String },
    ResponseBodyRegex { pattern: String, #[serde(default = "default_one")] group: usize },
    ResponseJsonField { path: String },
    Cookie { name: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenExtractor {
    pub var_name: String,
    pub source: ExtractorSource,
    #[serde(default = "default_true")]
    pub is_secret: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacroStep {
    pub name: String,
    pub target_host: String,
    pub target_port: u16,
    #[serde(default)]
    pub use_tls: bool,
    /// Raw HTTP/1.1 request template supporting `{{var}}` expansion.
    pub raw_request_template: String,
    #[serde(default = "default_true")]
    pub use_cookie_jar: bool,
    #[serde(default)]
    pub extractors: Vec<TokenExtractor>,
    /// Optional status code assertion (e.g. `[200, 204, 302]`); empty means any 2xx/3xx succeeds.
    #[serde(default)]
    pub expected_status_codes: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidityCheck {
    /// Status codes that indicate an expired/invalid session (e.g. `[401, 403]`).
    #[serde(default)]
    pub invalid_status_codes: Vec<u16>,
    /// Regex matched against response body indicating session expiry (e.g. `session expired|login required`).
    #[serde(default)]
    pub invalid_body_regex: Option<String>,
    /// Regex matched against `Location` header indicating redirect to login.
    #[serde(default)]
    pub invalid_location_regex: Option<String>,
}

impl ValidityCheck {
    pub fn is_invalid(
        &self,
        status_code: Option<u16>,
        location_header: Option<&str>,
        body_text: &str,
    ) -> Option<String> {
        if let Some(code) = status_code {
            if self.invalid_status_codes.contains(&code) {
                return Some(format!("status={code}"));
            }
        }
        if let (Some(pat), Some(loc)) = (&self.invalid_location_regex, location_header) {
            if !pat.is_empty() {
                if let Ok(re) = Regex::new(pat) {
                    if re.is_match(loc) {
                        return Some(format!("location matched /{pat}/"));
                    }
                }
            }
        }
        if let Some(ref pat) = self.invalid_body_regex {
            if !pat.is_empty() {
                if let Ok(re) = Regex::new(pat) {
                    if re.is_match(body_text) {
                        return Some(format!("body matched /{pat}/"));
                    }
                }
            }
        }
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "target", rename_all = "snake_case")]
pub enum TokenInjection {
    Header { name: String, var_name: String, #[serde(default)] prefix: String },
    Cookie { name: String, var_name: String },
    QueryParam { name: String, var_name: String },
    FormField { name: String, var_name: String },
    JsonField { name: String, var_name: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_priority")]
    pub priority: i32,
    pub session_id: String,
    #[serde(default = "default_wildcard")]
    pub host_pattern: String,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default = "default_true")]
    pub use_cookie_jar: bool,
    #[serde(default = "default_true")]
    pub inject_auth_headers: bool,
    #[serde(default)]
    pub pre_macro: Vec<MacroStep>,
    #[serde(default)]
    pub inject_targets: Vec<TokenInjection>,
    #[serde(default)]
    pub validity_check: Option<ValidityCheck>,
    #[serde(default)]
    pub recovery_macro: Vec<MacroStep>,
    #[serde(default)]
    pub post_macro: Vec<MacroStep>,
    #[serde(default = "default_one_u32")]
    pub max_recovery_retries: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionWorkspace {
    #[serde(default)]
    pub sessions: Vec<SessionProfile>,
    #[serde(default)]
    pub environments: Vec<EnvironmentProfile>,
    #[serde(default)]
    pub rules: Vec<SessionRule>,
}

impl SessionWorkspace {
    pub fn redacted(&self) -> Self {
        let mut copy = self.clone();
        copy.sessions = copy.sessions.iter().map(|s| s.redacted()).collect();
        for env in &mut copy.environments {
            for v in &mut env.vars {
                if v.is_secret && !v.value.is_empty() {
                    v.value = SECRET_REDACTED.to_string();
                }
            }
        }
        copy
    }

    pub fn matching_rules(&self, session_id: &str, host: &str, path: &str) -> Vec<&SessionRule> {
        let mut matched: Vec<&SessionRule> = self
            .rules
            .iter()
            .filter(|r| {
                r.enabled
                    && r.session_id == session_id
                    && host_glob_matches(&r.host_pattern, host)
                    && r.path_prefix
                        .as_deref()
                        .map(|pfx| pfx.is_empty() || path.starts_with(pfx))
                        .unwrap_or(true)
            })
            .collect();
        matched.sort_by_key(|r| r.priority);
        matched
    }

    /// Resolve merged variable map with explicit precedence:
    /// Session profile vars > higher-priority Environment > lower-priority Environment.
    pub fn resolve_vars(&self, session: &SessionProfile) -> BTreeMap<String, EnvVar> {
        let mut envs: Vec<&EnvironmentProfile> =
            self.environments.iter().filter(|e| e.enabled).collect();
        // Apply lowest priority (largest number) first so higher priority overwrites
        envs.sort_by(|a, b| b.priority.cmp(&a.priority));

        let mut merged = BTreeMap::new();
        for env in envs {
            for v in &env.vars {
                merged.insert(v.key.clone(), v.clone());
            }
        }
        for v in &session.vars {
            merged.insert(v.key.clone(), v.clone());
        }
        merged
    }

    /// Collect all secret values across environments and sessions for defense-in-depth redaction.
    pub fn all_secret_values(&self) -> Vec<String> {
        let mut secrets = Vec::new();
        for env in &self.environments {
            for v in &env.vars {
                if v.is_secret && v.value.len() >= 4 {
                    secrets.push(v.value.clone());
                }
            }
        }
        for s in &self.sessions {
            for v in &s.vars {
                if v.is_secret && v.value.len() >= 4 {
                    secrets.push(v.value.clone());
                }
            }
            for c in &s.cookie_jar.cookies {
                if c.value.len() >= 4 {
                    secrets.push(c.value.clone());
                }
            }
        }
        secrets
    }
}

fn default_true() -> bool {
    true
}

fn default_priority() -> i32 {
    100
}

fn default_root_path() -> String {
    "/".to_string()
}

fn default_wildcard() -> String {
    "*".to_string()
}

fn default_one() -> usize {
    1
}

fn default_one_u32() -> u32 {
    1
}

/// Redact any known secret values from log/trace/error text so secrets stay out of ordinary logs.
pub fn redact_secrets(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for s in secrets {
        if !s.is_empty() && out.contains(s.as_str()) {
            out = out.replace(s.as_str(), SECRET_REDACTED);
        }
    }
    out
}

/// Expand `{{key}}` placeholders inside raw bytes using `vars`, returning redacted trace labels.
///
/// `{{totp:NAME}}` expands to the current one-time password for the variable `NAME`, whose value
/// is a Base32 seed or an `otpauth://totp/...` URI (which sets digits, period and algorithm).
/// The code is computed at expansion time, so every send and every retry gets a fresh one.
pub fn expand_template_bytes(
    raw: &[u8],
    vars: &BTreeMap<String, EnvVar>,
) -> (Vec<u8>, Vec<String>) {
    expand_template_bytes_at(raw, vars, crate::totp::unix_now())
}

/// [`expand_template_bytes`] with an explicit clock for `{{totp:NAME}}` placeholders.
pub fn expand_template_bytes_at(
    raw: &[u8],
    vars: &BTreeMap<String, EnvVar>,
    unix_time: u64,
) -> (Vec<u8>, Vec<String>) {
    let (mut out, mut traces) = expand_totp_placeholders(raw, vars, unix_time);
    for (k, ev) in vars {
        let needle = format!("{{{{{k}}}}}");
        let nb = needle.as_bytes();
        if let Some(_) = out.windows(nb.len()).position(|w| w == nb) {
            let mut replaced = Vec::with_capacity(out.len());
            let mut i = 0usize;
            while i < out.len() {
                if i + nb.len() <= out.len() && &out[i..i + nb.len()] == nb {
                    replaced.extend_from_slice(ev.value.as_bytes());
                    i += nb.len();
                } else {
                    replaced.push(out[i]);
                    i += 1;
                }
            }
            out = replaced;
            traces.push(format!(
                "session.var_expand:{k}{}",
                if ev.is_secret { "=<REDACTED>" } else { "" }
            ));
        }
    }
    (out, traces)
}

const TOTP_PREFIX: &[u8] = b"{{totp:";

fn expand_totp_placeholders(raw: &[u8], vars: &BTreeMap<String, EnvVar>, unix_time: u64) -> (Vec<u8>, Vec<String>) {
    let mut traces = Vec::new();
    if !raw.windows(TOTP_PREFIX.len()).any(|w| w == TOTP_PREFIX) {
        return (raw.to_vec(), traces);
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i..].starts_with(TOTP_PREFIX) {
            let name_start = i + TOTP_PREFIX.len();
            if let Some(len) = raw[name_start..].windows(2).take(128).position(|w| w == b"}}") {
                let name = String::from_utf8_lossy(&raw[name_start..name_start + len]).trim().to_string();
                let code = vars
                    .get(&name)
                    .ok_or_else(|| "no such variable".to_string())
                    .and_then(|var| crate::totp::config_from_seed(&var.value))
                    .and_then(|config| config.totp_at(unix_time, 0));
                match code {
                    Ok(code) => {
                        out.extend_from_slice(code.as_bytes());
                        traces.push(format!("session.totp:{name}"));
                        i = name_start + len + 2;
                        continue;
                    }
                    Err(reason) => traces.push(format!("session.totp_failed:{name}: {reason}")),
                }
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    (out, traces)
}

#[cfg(test)]
mod totp_template_tests {
    use super::*;

    #[test]
    fn totp_placeholders_expand_to_the_current_code_without_leaking_the_seed() {
        let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let mut vars = BTreeMap::new();
        vars.insert("mfa".to_string(), EnvVar { key: "mfa".into(), value: seed.into(), is_secret: true });
        vars.insert(
            "mfa8".to_string(),
            EnvVar { key: "mfa8".into(), value: format!("otpauth://totp/x?secret={seed}&digits=8"), is_secret: true },
        );
        let raw = b"POST /login HTTP/1.1\r\n\r\n{\"otp\":\"{{totp:mfa}}\",\"otp8\":\"{{totp:mfa8}}\",\"x\":\"{{totp:missing}}\"}\xff";
        let (out, traces) = expand_template_bytes_at(raw, &vars, 59);
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("\"otp\":\"287082\""), "{text}");
        assert!(text.contains("\"otp8\":\"94287082\""), "{text}");
        assert!(text.contains("{{totp:missing}}"), "an unknown variable is left as written");
        assert_eq!(out.last(), Some(&0xff), "other bytes are untouched");
        let (later, _) = expand_template_bytes_at(raw, &vars, 89);
        assert_ne!(later, out, "the next time step gives a fresh code");
        let joined = traces.join(" ");
        assert!(!joined.contains(seed) && joined.contains("session.totp:mfa"), "{joined}");
        assert!(!text.contains(seed));
    }
}

pub fn expand_template_string(tpl: &str, vars: &BTreeMap<String, EnvVar>) -> String {
    let (bytes, _) = expand_template_bytes(tpl.as_bytes(), vars);
    String::from_utf8_lossy(&bytes).to_string()
}

fn is_protected(protected: &[String], candidate: &str) -> bool {
    protected
        .iter()
        .any(|p| p.eq_ignore_ascii_case(candidate.trim()))
}

/// Byte-safely set or insert an HTTP header in raw wire bytes, preserving all other headers,
/// binary bytes, and line endings. Skips modification if `name` is in `protected_fields`.
pub fn upsert_raw_header(
    raw: &[u8],
    name: &str,
    value: &str,
    protected_fields: &[String],
) -> (Vec<u8>, Option<String>) {
    if is_protected(protected_fields, name) {
        return (
            raw.to_vec(),
            Some(format!("session.skip_protected_header:{name}")),
        );
    }
    let Some((hdr_end, body_offset, sep)) = find_header_end(raw) else {
        return (raw.to_vec(), None);
    };
    let lines = split_raw_lines(&raw[..hdr_end]);
    let Some(&(first, first_eol)) = lines.first() else {
        return (raw.to_vec(), None);
    };

    let mut out = Vec::with_capacity(raw.len() + name.len() + value.len() + 8);
    out.extend_from_slice(first);
    let mut replaced = false;

    if lines.len() > 1 {
        out.extend_from_slice(first_eol);
        for (idx, &(line, eol)) in lines.iter().skip(1).enumerate() {
            let is_last = idx + 2 == lines.len();
            if !replaced {
                if let Some(colon) = line.iter().position(|&b| b == b':') {
                    let hname = String::from_utf8_lossy(&line[..colon]);
                    if hname.trim().eq_ignore_ascii_case(name) {
                        out.extend_from_slice(&line[..=colon]);
                        out.extend_from_slice(b" ");
                        out.extend_from_slice(value.as_bytes());
                        if !is_last {
                            out.extend_from_slice(eol);
                        }
                        replaced = true;
                        continue;
                    }
                }
            }
            out.extend_from_slice(line);
            if !is_last {
                out.extend_from_slice(eol);
            }
        }
    }

    if !replaced {
        out.extend_from_slice(sep);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
    }

    out.extend_from_slice(&raw[hdr_end..body_offset]);
    out.extend_from_slice(&raw[body_offset..]);
    (out, Some(format!("session.set_header:{name}")))
}

/// Merge cookies from `jar` into raw request bytes without clobbering any cookie whose name
/// is listed in `protected_fields` (such as an active fuzz insertion point!).
pub fn apply_cookie_jar_to_request(
    raw: &[u8],
    jar: &CookieJar,
    host: &str,
    path: &str,
    is_tls: bool,
    now_ms: i64,
    protected_fields: &[String],
) -> (Vec<u8>, Vec<String>) {
    let matching = jar.matching_cookies(host, path, is_tls, now_ms);
    if matching.is_empty() {
        return (raw.to_vec(), Vec::new());
    }
    if is_protected(protected_fields, "cookie") {
        return (
            raw.to_vec(),
            vec!["session.skip_protected_header:cookie".to_string()],
        );
    }

    // Parse existing request cookies (preserving order & any non-jar or protected cookies!)
    let mut merged_pairs: Vec<(String, String)> = Vec::new();
    let mut traces = Vec::new();
    let inspected = inspect_http_message(raw, 64 * 1024);
    for c in &inspected.cookies {
        merged_pairs.push((c.name.clone(), c.raw_value.clone()));
    }

    for jc in matching {
        if is_protected(protected_fields, &jc.name)
            || is_protected(protected_fields, &format!("cookie:{}", jc.name))
        {
            traces.push(format!("session.skip_protected_cookie:{}", jc.name));
            continue;
        }
        if let Some(existing) = merged_pairs.iter_mut().find(|(n, _)| n == &jc.name) {
            if existing.1 != jc.value {
                existing.1 = jc.value.clone();
                traces.push(format!("session.cookie_update:{}", jc.name));
            }
        } else {
            merged_pairs.push((jc.name.clone(), jc.value.clone()));
            traces.push(format!("session.cookie_add:{}", jc.name));
        }
    }

    if traces.iter().all(|t| t.starts_with("session.skip_")) {
        return (raw.to_vec(), traces);
    }

    let cookie_val = merged_pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    let (updated, _) = upsert_raw_header(raw, "Cookie", &cookie_val, &[]);
    (updated, traces)
}

/// Apply an explicit `TokenInjection` (header, cookie, query param, form field, or JSON field)
/// while strictly honoring `protected_fields` and updating `Content-Length` cleanly when body changes.
pub fn apply_token_injection(
    raw: &[u8],
    inj: &TokenInjection,
    vars: &BTreeMap<String, EnvVar>,
    protected_fields: &[String],
) -> (Vec<u8>, Option<String>) {
    match inj {
        TokenInjection::Header {
            name,
            var_name,
            prefix,
        } => {
            let Some(ev) = vars.get(var_name) else {
                return (raw.to_vec(), None);
            };
            let full_val = format!("{prefix}{}", ev.value);
            upsert_raw_header(raw, name, &full_val, protected_fields)
        }
        TokenInjection::Cookie { name, var_name } => {
            if is_protected(protected_fields, name)
                || is_protected(protected_fields, &format!("cookie:{name}"))
            {
                return (
                    raw.to_vec(),
                    Some(format!("session.skip_protected_cookie:{name}")),
                );
            }
            let Some(ev) = vars.get(var_name) else {
                return (raw.to_vec(), None);
            };
            let mut tmp_jar = CookieJar::default();
            tmp_jar.set_cookie(name.clone(), ev.value.clone(), "localhost");
            let (out, _) =
                apply_cookie_jar_to_request(raw, &tmp_jar, "localhost", "/", true, 0, protected_fields);
            (out, Some(format!("session.inject_cookie:{name}")))
        }
        TokenInjection::QueryParam { name, var_name } => {
            if is_protected(protected_fields, name)
                || is_protected(protected_fields, &format!("query:{name}"))
            {
                return (
                    raw.to_vec(),
                    Some(format!("session.skip_protected_query:{name}")),
                );
            }
            let Some(ev) = vars.get(var_name) else {
                return (raw.to_vec(), None);
            };
            let inspected = inspect_http_message(raw, 64 * 1024);
            if let Some(f) = inspected.query_params.iter().find(|q| q.name == *name) {
                if let Some(span) = f.span {
                    if let Ok(res) = apply_span_edit(
                        raw,
                        &SpanEditRequest {
                            span,
                            replacement_text: Some(ev.value.clone()),
                            replacement_base64: None,
                            reencode_ops: vec![crate::codec::CodecOp::UrlEncode],
                            json_escape_string: false,
                            auto_content_length: false,
                            newline_mode: NewlineMode::Preserve,
                        },
                    ) {
                        return (res.raw_bytes, Some(format!("session.inject_query:{name}")));
                    }
                }
            }
            (raw.to_vec(), None)
        }
        TokenInjection::FormField { name, var_name } => {
            if is_protected(protected_fields, name)
                || is_protected(protected_fields, &format!("form:{name}"))
            {
                return (
                    raw.to_vec(),
                    Some(format!("session.skip_protected_form:{name}")),
                );
            }
            let Some(ev) = vars.get(var_name) else {
                return (raw.to_vec(), None);
            };
            let inspected = inspect_http_message(raw, 64 * 1024);
            if let Some(f) = inspected.form_params.iter().find(|p| p.name == *name) {
                if let Some(span) = f.span {
                    if let Ok(res) = apply_span_edit(
                        raw,
                        &SpanEditRequest {
                            span,
                            replacement_text: Some(ev.value.clone()),
                            replacement_base64: None,
                            reencode_ops: vec![crate::codec::CodecOp::UrlEncode],
                            json_escape_string: false,
                            auto_content_length: true,
                            newline_mode: NewlineMode::Preserve,
                        },
                    ) {
                        return (res.raw_bytes, Some(format!("session.inject_form:{name}")));
                    }
                }
            }
            (raw.to_vec(), None)
        }
        TokenInjection::JsonField { name, var_name } => {
            if is_protected(protected_fields, name)
                || is_protected(protected_fields, &format!("json:{name}"))
            {
                return (
                    raw.to_vec(),
                    Some(format!("session.skip_protected_json:{name}")),
                );
            }
            let Some(ev) = vars.get(var_name) else {
                return (raw.to_vec(), None);
            };
            let inspected = inspect_http_message(raw, 64 * 1024);
            if let Some(f) = inspected.json_fields.iter().find(|p| p.name == *name) {
                if let Some(span) = f.span {
                    let is_str = f.encoding.as_deref() == Some("json_string");
                    if let Ok(res) = apply_span_edit(
                        raw,
                        &SpanEditRequest {
                            span,
                            replacement_text: Some(ev.value.clone()),
                            replacement_base64: None,
                            reencode_ops: Vec::new(),
                            json_escape_string: is_str,
                            auto_content_length: true,
                            newline_mode: NewlineMode::Preserve,
                        },
                    ) {
                        return (res.raw_bytes, Some(format!("session.inject_json:{name}")));
                    }
                }
            }
            (raw.to_vec(), None)
        }
    }
}

/// Detect field names containing a `§...§` fuzz insertion point so session handling rules
/// never accidentally overwrite the operator's active fuzz position.
pub fn detect_fuzz_protected_fields(template_raw: &[u8]) -> Vec<String> {
    let inspected = inspect_http_message(template_raw, 64 * 1024);
    let mut protected = Vec::new();
    let check_list = |fields: &[crate::inspector::InspectedField], prefix: &str, out: &mut Vec<String>| {
        for f in fields {
            if f.raw_value.contains('§') || f.decoded_value.contains('§') {
                if !prefix.is_empty() {
                    out.push(format!("{prefix}:{}", f.name));
                }
                out.push(f.name.clone());
            }
        }
    };
    check_list(&inspected.headers, "", &mut protected);
    check_list(&inspected.cookies, "cookie", &mut protected);
    check_list(&inspected.query_params, "query", &mut protected);
    check_list(&inspected.form_params, "form", &mut protected);
    check_list(&inspected.json_fields, "json", &mut protected);
    protected
}

/// Extract a token value from a response using `TokenExtractor` (header, body regex, JSON path, or cookie).
pub fn extract_token_from_response(
    resp_raw: &[u8],
    jar: &CookieJar,
    ext: &TokenExtractor,
) -> Option<String> {
    let inspected = inspect_http_message(resp_raw, 2 * 1024 * 1024);
    match &ext.source {
        ExtractorSource::ResponseHeader { name } => inspected
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.decoded_value.clone()),
        ExtractorSource::ResponseBodyRegex { pattern, group } => {
            let re = Regex::new(pattern).ok()?;
            let caps = re.captures(&inspected.decoded_body_text)?;
            caps.get(*group)
                .or_else(|| caps.get(0))
                .map(|m| m.as_str().to_string())
        }
        ExtractorSource::ResponseJsonField { path } => inspected
            .json_fields
            .iter()
            .find(|f| f.name == *path)
            .map(|f| f.decoded_value.clone()),
        ExtractorSource::Cookie { name } => jar.get_value(name).map(|s| s.to_string()),
    }
}

/// Recalculate Content-Length on raw bytes if body changed during template expansion.
pub fn finalize_session_request_bytes(raw: &[u8]) -> Vec<u8> {
    recalculate_content_length_with_trace(raw).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_jar_scoping_expiry_and_fuzz_protection_work() {
        let mut jar = CookieJar::default();
        jar.ingest_set_cookie("sid=fresh123; Path=/app; HttpOnly; Secure", "app.local", "/app/login", 1000);
        jar.ingest_set_cookie("temp=bye; Max-Age=0; Path=/", "app.local", "/", 1000);
        jar.ingest_set_cookie("other=zzz; Path=/", "other.local", "/", 1000);

        // Secure cookie not sent over plain HTTP, sent over HTTPS to /app/*
        assert!(jar.matching_cookies("app.local", "/app/home", false, 2000).is_empty());
        let matched = jar.matching_cookies("app.local", "/app/home", true, 2000);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].name, "sid");
        assert_eq!(matched[0].value, "fresh123");

        // Fuzz insertion point inside `sid` MUST NOT be overwritten by cookie jar!
        let tpl = "GET /app/home HTTP/1.1\r\nHost: app.local\r\nCookie: sid=§FUZZ§\r\n\r\n".as_bytes();
        let protected = detect_fuzz_protected_fields(tpl);
        assert!(protected.iter().any(|p| p == "sid"));

        let req_with_payload = b"GET /app/home HTTP/1.1\r\nHost: app.local\r\nCookie: sid=PAYLOAD1\r\n\r\n";
        let (out, traces) = apply_cookie_jar_to_request(
            req_with_payload,
            &jar,
            "app.local",
            "/app/home",
            true,
            2000,
            &protected,
        );
        assert!(String::from_utf8_lossy(&out).contains("Cookie: sid=PAYLOAD1"));
        assert!(traces.iter().any(|t| t.contains("skip_protected_cookie") || t.contains("skip_protected_header")));
    }

    #[test]
    fn env_precedence_secret_redaction_and_extractors_work() {
        let ws = SessionWorkspace {
            environments: vec![
                EnvironmentProfile {
                    id: "e-low".into(),
                    name: "base".into(),
                    enabled: true,
                    priority: 20,
                    vars: vec![
                        EnvVar { key: "api_key".into(), value: "low-secret".into(), is_secret: true },
                        EnvVar { key: "host".into(), value: "base.local".into(), is_secret: false },
                    ],
                },
                EnvironmentProfile {
                    id: "e-high".into(),
                    name: "staging".into(),
                    enabled: true,
                    priority: 10,
                    vars: vec![
                        EnvVar { key: "api_key".into(), value: "staging-secret-999".into(), is_secret: true },
                    ],
                },
            ],
            sessions: vec![SessionProfile {
                id: "s1".into(),
                name: "alice".into(),
                description: String::new(),
                enabled: true,
                cookie_jar: CookieJar::default(),
                vars: vec![EnvVar {
                    key: "csrf".into(),
                    value: "tok-abc".into(),
                    is_secret: true,
                }],
                auth_headers: Vec::new(),
            }],
            rules: Vec::new(),
        };

        let merged = ws.resolve_vars(&ws.sessions[0]);
        assert_eq!(merged["api_key"].value, "staging-secret-999");
        assert_eq!(merged["host"].value, "base.local");
        assert_eq!(merged["csrf"].value, "tok-abc");

        let red = ws.redacted();
        assert_eq!(red.environments[1].vars[0].value, SECRET_REDACTED);
        assert_eq!(red.sessions[0].vars[0].value, SECRET_REDACTED);

        let (expanded, traces) = expand_template_bytes(
            b"POST /x HTTP/1.1\r\nX-Key: {{api_key}}\r\n\r\n",
            &merged,
        );
        assert!(String::from_utf8_lossy(&expanded).contains("X-Key: staging-secret-999"));
        assert!(!traces.join(" ").contains("staging-secret-999"));

        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"access_token\":\"jwt-live-42\"}";
        let tok = extract_token_from_response(
            resp,
            &CookieJar::default(),
            &TokenExtractor {
                var_name: "access_token".into(),
                source: ExtractorSource::ResponseJsonField {
                    path: "access_token".into(),
                },
                is_secret: true,
            },
        );
        assert_eq!(tok.as_deref(), Some("jwt-live-42"));
    }
}
