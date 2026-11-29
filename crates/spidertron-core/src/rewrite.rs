use crate::http::{find_header_end, recalculate_content_length_with_trace, split_raw_lines};
use regex::bytes::Regex as BytesRegex;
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

/// Applies ordered enabled rewrite rules for the given direction strictly on raw bytes
/// (preserving invalid UTF-8, NULs, and line endings in untouched spans).
/// Returns `(rewritten_bytes, applied_transform_labels)`.
pub fn apply_rewrite_rules_with_trace(
    raw: &[u8],
    rules: &[RewriteRule],
    direction: RewriteDirection,
) -> (Vec<u8>, Vec<String>) {
    let mut ordered: Vec<&RewriteRule> = rules
        .iter()
        .filter(|r| r.enabled && r.direction == direction && !r.match_pattern.is_empty())
        .collect();
    if ordered.is_empty() {
        return (raw.to_vec(), Vec::new());
    }
    ordered.sort_by_key(|r| r.priority);

    let mut current = raw.to_vec();
    let mut applied = Vec::new();
    let mut body_changed = false;

    for rule in ordered {
        let (next, changed, touched_body) = apply_single_rule(&current, rule);
        if changed {
            current = next;
            let label = if rule.name.trim().is_empty() {
                rule.id.clone()
            } else {
                rule.name.trim().to_string()
            };
            applied.push(format!("rewrite.{}:{label}", direction.as_str()));
            if touched_body {
                body_changed = true;
            }
        }
    }

    if body_changed {
        let (recalc, cl_changed) = recalculate_content_length_with_trace(&current);
        current = recalc;
        if cl_changed {
            applied.push("http.recalculate_content_length".to_string());
        }
    }

    (current, applied)
}

/// Applies ordered enabled rewrite rules for the given direction.
/// Returns `(rewritten_bytes, was_modified)`.
pub fn apply_rewrite_rules(
    raw: &[u8],
    rules: &[RewriteRule],
    direction: RewriteDirection,
) -> (Vec<u8>, bool) {
    let (out, applied) = apply_rewrite_rules_with_trace(raw, rules, direction);
    (out, !applied.is_empty())
}

fn replace_bytes_literal(input: &[u8], pattern: &[u8], replacement: &[u8]) -> (Vec<u8>, bool) {
    if pattern.is_empty() || pattern.len() > input.len() {
        return (input.to_vec(), false);
    }
    let mut out = Vec::with_capacity(input.len());
    let mut pos = 0usize;
    let mut changed = false;
    while pos + pattern.len() <= input.len() {
        if &input[pos..pos + pattern.len()] == pattern {
            out.extend_from_slice(replacement);
            pos += pattern.len();
            changed = true;
        } else {
            out.push(input[pos]);
            pos += 1;
        }
    }
    if !changed {
        return (input.to_vec(), false);
    }
    out.extend_from_slice(&input[pos..]);
    (out, true)
}

fn replace_bytes(input: &[u8], pattern: &str, replacement: &str, is_regex: bool) -> (Vec<u8>, bool) {
    if is_regex {
        let Ok(re) = BytesRegex::new(pattern) else {
            return (input.to_vec(), false);
        };
        let out = re.replace_all(input, replacement.as_bytes());
        let changed = out.as_ref() != input;
        (out.into_owned(), changed)
    } else {
        replace_bytes_literal(input, pattern.as_bytes(), replacement.as_bytes())
    }
}

fn apply_single_rule(raw: &[u8], rule: &RewriteRule) -> (Vec<u8>, bool, bool) {
    if rule.target == RewriteTarget::Raw {
        let (replaced, changed) =
            replace_bytes(raw, &rule.match_pattern, &rule.replace_value, rule.is_regex);
        return (replaced, changed, false);
    }

    let Some((hdr_end, body_offset, _)) = find_header_end(raw) else {
        return (raw.to_vec(), false, false);
    };

    match rule.target {
        RewriteTarget::Body => {
            let (replaced, changed) = replace_bytes(
                &raw[body_offset..],
                &rule.match_pattern,
                &rule.replace_value,
                rule.is_regex,
            );
            if !changed {
                return (raw.to_vec(), false, false);
            }
            let mut out = Vec::with_capacity(body_offset + replaced.len());
            out.extend_from_slice(&raw[..body_offset]);
            out.extend_from_slice(&replaced);
            (out, true, true)
        }
        RewriteTarget::FirstLine => {
            let lines = split_raw_lines(&raw[..hdr_end]);
            let Some(&(first, first_eol)) = lines.first() else {
                return (raw.to_vec(), false, false);
            };
            let (new_first, changed) = replace_bytes(
                first,
                &rule.match_pattern,
                &rule.replace_value,
                rule.is_regex,
            );
            if !changed {
                return (raw.to_vec(), false, false);
            }
            let mut out = Vec::with_capacity(raw.len() + 32);
            out.extend_from_slice(&new_first);
            out.extend_from_slice(first_eol);
            let rest_start = first.len() + first_eol.len();
            out.extend_from_slice(&raw[rest_start..]);
            (out, true, false)
        }
        RewriteTarget::Header => {
            let lines = split_raw_lines(&raw[..hdr_end]);
            if lines.len() <= 1 {
                return (raw.to_vec(), false, false);
            }
            let mut changed_any = false;
            let mut rebuilt: Vec<(Vec<u8>, &[u8])> = Vec::with_capacity(lines.len());
            rebuilt.push((lines[0].0.to_vec(), lines[0].1));
            for &(line, eol) in lines.iter().skip(1) {
                let (new_line, changed) = replace_bytes(
                    line,
                    &rule.match_pattern,
                    &rule.replace_value,
                    rule.is_regex,
                );
                if changed {
                    changed_any = true;
                }
                rebuilt.push((new_line, eol));
            }
            if !changed_any {
                return (raw.to_vec(), false, false);
            }
            let mut out = Vec::with_capacity(raw.len() + 32);
            for (line, eol) in rebuilt {
                out.extend_from_slice(&line);
                out.extend_from_slice(eol);
            }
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
        let (out, applied) = apply_rewrite_rules_with_trace(req, &rules, RewriteDirection::Request);
        assert_eq!(
            applied,
            vec![
                "rewrite.request:UA".to_string(),
                "rewrite.request:Role".to_string(),
                "http.recalculate_content_length".to_string()
            ]
        );
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("User-Agent: Spidertron"));
        assert!(s.contains("Content-Length: 18"));
        assert!(s.ends_with("\r\n\r\nrole=administrator"));
    }

    #[test]
    fn rewrite_preserves_invalid_utf8_and_nuls_in_untouched_headers_and_body() {
        let req = b"POST /bin HTTP/1.1\r\nHost: demo\r\nX-Raw: \xff\x00\xfe\nUser-Agent: Old\r\nContent-Length: 5\r\n\r\n\x00\x80\xffab";
        let rules = vec![RewriteRule {
            id: "1".into(),
            project_id: "p1".into(),
            name: "UA".into(),
            direction: RewriteDirection::Request,
            target: RewriteTarget::Header,
            match_pattern: "Old".into(),
            replace_value: "New".into(),
            is_regex: false,
            enabled: true,
            priority: 1,
        }];
        let (out, modified) = apply_rewrite_rules(req, &rules, RewriteDirection::Request);
        assert!(modified);
        assert!(out.windows(11).any(|w| w == b"X-Raw: \xff\x00\xfe\n"));
        assert!(out.windows(15).any(|w| w == b"User-Agent: New"));
        assert!(out.ends_with(b"\r\n\r\n\x00\x80\xffab"));
    }
}
