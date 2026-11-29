use crate::http::{find_header_end, recalculate_content_length};
use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RewriteDirection {
    Request,
    Response,
}

impl RewriteDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            RewriteDirection::Request => "request",
            RewriteDirection::Response => "response",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "response" => RewriteDirection::Response,
            _ => RewriteDirection::Request,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RewriteTarget {
    FirstLine,
    Header,
    Body,
    Raw,
}

impl RewriteTarget {
    pub fn as_str(&self) -> &'static str {
        match self {
            RewriteTarget::FirstLine => "first_line",
            RewriteTarget::Header => "header",
            RewriteTarget::Body => "body",
            RewriteTarget::Raw => "raw",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "first_line" => RewriteTarget::FirstLine,
            "header" => RewriteTarget::Header,
            "body" => RewriteTarget::Body,
            _ => RewriteTarget::Raw,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RewriteRule {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub direction: RewriteDirection,
    pub target: RewriteTarget,
    pub match_pattern: String,
    pub replace_value: String,
    pub is_regex: bool,
    pub enabled: bool,
    pub priority: i32,
}

/// Applies ordered enabled rewrite rules for the given direction.
/// Returns `(rewritten_bytes, was_modified)`.
pub fn apply_rewrite_rules(
    raw: &[u8],
    rules: &[RewriteRule],
    direction: RewriteDirection,
) -> (Vec<u8>, bool) {
    let mut ordered: Vec<&RewriteRule> = rules
        .iter()
        .filter(|r| r.enabled && r.direction == direction && !r.match_pattern.is_empty())
        .collect();
    if ordered.is_empty() {
        return (raw.to_vec(), false);
    }
    ordered.sort_by_key(|r| r.priority);

    let mut current = raw.to_vec();
    let mut modified_any = false;
    let mut body_changed = false;

    for rule in ordered {
        let (next, changed, touched_body) = apply_single_rule(&current, rule);
        if changed {
            current = next;
            modified_any = true;
            if touched_body {
                body_changed = true;
            }
        }
    }

    if body_changed {
        current = recalculate_content_length(&current);
    }

    (current, modified_any)
}

fn replace_text(input: &str, pattern: &str, replacement: &str, is_regex: bool) -> (String, bool) {
    if is_regex {
        let Ok(re) = Regex::new(pattern) else {
            return (input.to_string(), false);
        };
        let out = re.replace_all(input, replacement);
        let changed = out.as_ref() != input;
        (out.into_owned(), changed)
    } else {
        if !input.contains(pattern) {
            return (input.to_string(), false);
        }
        (input.replace(pattern, replacement), true)
    }
}

fn apply_single_rule(raw: &[u8], rule: &RewriteRule) -> (Vec<u8>, bool, bool) {
    if rule.target == RewriteTarget::Raw {
        let text = String::from_utf8_lossy(raw);
        let (replaced, changed) =
            replace_text(&text, &rule.match_pattern, &rule.replace_value, rule.is_regex);
        return (replaced.into_bytes(), changed, false);
    }

    let Some((hdr_end, body_offset, sep)) = find_header_end(raw) else {
        return (raw.to_vec(), false, false);
    };
    let sep_str = if sep == b"\r\n" { "\r\n" } else { "\n" };

    match rule.target {
        RewriteTarget::Body => {
            let body_text = String::from_utf8_lossy(&raw[body_offset..]);
            let (replaced, changed) = replace_text(
                &body_text,
                &rule.match_pattern,
                &rule.replace_value,
                rule.is_regex,
            );
            if !changed {
                return (raw.to_vec(), false, false);
            }
            let mut out = Vec::with_capacity(body_offset + replaced.len());
            out.extend_from_slice(&raw[..body_offset]);
            out.extend_from_slice(replaced.as_bytes());
            (out, true, true)
        }
        RewriteTarget::FirstLine => {
            let header_text = String::from_utf8_lossy(&raw[..hdr_end]);
            let mut lines: Vec<&str> = header_text.split(sep_str).collect();
            if lines.is_empty() {
                return (raw.to_vec(), false, false);
            }
            let (new_first, changed) = replace_text(
                lines[0],
                &rule.match_pattern,
                &rule.replace_value,
                rule.is_regex,
            );
            if !changed {
                return (raw.to_vec(), false, false);
            }
            let mut out = Vec::with_capacity(raw.len() + 32);
            out.extend_from_slice(new_first.as_bytes());
            for line in lines.drain(1..) {
                out.extend_from_slice(sep_str.as_bytes());
                out.extend_from_slice(line.as_bytes());
            }
            out.extend_from_slice(&raw[hdr_end..]);
            (out, true, false)
        }
        RewriteTarget::Header => {
            let header_text = String::from_utf8_lossy(&raw[..hdr_end]);
            let mut lines: Vec<String> = header_text.split(sep_str).map(|s| s.to_string()).collect();
            if lines.len() <= 1 {
                return (raw.to_vec(), false, false);
            }
            let mut changed_any = false;
            for line in lines.iter_mut().skip(1) {
                let (new_line, changed) = replace_text(
                    line,
                    &rule.match_pattern,
                    &rule.replace_value,
                    rule.is_regex,
                );
                if changed {
                    *line = new_line;
                    changed_any = true;
                }
            }
            if !changed_any {
                return (raw.to_vec(), false, false);
            }
            let mut out = Vec::with_capacity(raw.len() + 32);
            out.extend_from_slice(lines.join(sep_str).as_bytes());
            out.extend_from_slice(&raw[hdr_end..]);
            (out, true, false)
        }
        RewriteTarget::Raw => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_header_and_body_and_updates_content_length() {
        let req = b"POST /login HTTP/1.1\r\nHost: demo\r\nUser-Agent: OldBot\r\nContent-Length: 9\r\n\r\nrole=user";
        let rules = vec![
            RewriteRule {
                id: "1".into(),
                project_id: "p1".into(),
                name: "UA".into(),
                direction: RewriteDirection::Request,
                target: RewriteTarget::Header,
                match_pattern: "OldBot".into(),
                replace_value: "Spidertron".into(),
                is_regex: false,
                enabled: true,
                priority: 1,
            },
            RewriteRule {
                id: "2".into(),
                project_id: "p1".into(),
                name: "Role".into(),
                direction: RewriteDirection::Request,
                target: RewriteTarget::Body,
                match_pattern: r"role=\w+".into(),
                replace_value: "role=administrator".into(),
                is_regex: true,
                enabled: true,
                priority: 2,
            },
        ];
        let (out, modified) = apply_rewrite_rules(req, &rules, RewriteDirection::Request);
        assert!(modified);
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("User-Agent: Spidertron"));
        assert!(s.contains("Content-Length: 18"));
        assert!(s.ends_with("\r\n\r\nrole=administrator"));
    }
}
