use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScopeRuleType {
    Include,
    Exclude,
}

impl ScopeRuleType {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScopeRuleType::Include => "include",
            ScopeRuleType::Exclude => "exclude",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "exclude" => ScopeRuleType::Exclude,
            _ => ScopeRuleType::Include,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScopeRule {
    pub id: String,
    pub project_id: String,
    pub rule_type: ScopeRuleType,
    pub scheme: Option<String>,
    pub host_pattern: String,
    pub port: Option<u16>,
    pub path_pattern: Option<String>,
    pub is_regex: bool,
    pub enabled: bool,
    pub priority: i32,
}

impl ScopeRule {
    pub fn matches(&self, scheme: &str, host: &str, port: u16, path: &str) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(ref s) = self.scheme {
            if !s.is_empty() && !s.eq_ignore_ascii_case(scheme) {
                return false;
            }
        }
        if let Some(p) = self.port {
            if p != port {
                return false;
            }
        }
        if !pattern_matches(&self.host_pattern, host, self.is_regex, true) {
            return false;
        }
        if let Some(ref pp) = self.path_pattern {
            if !pp.is_empty() && !pattern_matches(pp, path, self.is_regex, false) {
                return false;
            }
        }
        true
    }
}

fn pattern_matches(pattern: &str, value: &str, is_regex: bool, case_insensitive: bool) -> bool {
    if pattern.is_empty() || pattern == "*" {
        return true;
    }
    if is_regex {
        let pat = if case_insensitive {
            format!("(?i){pattern}")
        } else {
            pattern.to_string()
        };
        return Regex::new(&pat).map(|r| r.is_match(value)).unwrap_or(false);
    }
    glob_match(pattern, value, case_insensitive)
}

fn glob_match(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    let p_str = if case_insensitive {
        pattern.to_ascii_lowercase()
    } else {
        pattern.to_string()
    };
    let t_str = if case_insensitive {
        text.to_ascii_lowercase()
    } else {
        text.to_string()
    };
    let p: Vec<char> = p_str.chars().collect();
    let t: Vec<char> = t_str.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Evaluates whether a target URL is in-scope given a project's ordered scope rules.
/// Precedence:
/// - If there are no enabled include rules, returns `false` for active targeting unless `default_allow_when_empty` is true.
/// - Any matching enabled `Exclude` rule overrides `Include` rules.
pub fn is_in_scope(
    rules: &[ScopeRule],
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
    default_allow_when_empty: bool,
) -> bool {
    let enabled: Vec<&ScopeRule> = rules.iter().filter(|r| r.enabled).collect();
    if enabled.is_empty() {
        return default_allow_when_empty;
    }
    let has_includes = enabled
        .iter()
        .any(|r| r.rule_type == ScopeRuleType::Include);

    let included = if has_includes {
        enabled
            .iter()
            .any(|r| r.rule_type == ScopeRuleType::Include && r.matches(scheme, host, port, path))
    } else {
        default_allow_when_empty
    };

    if !included {
        return false;
    }

    let excluded = enabled
        .iter()
        .any(|r| r.rule_type == ScopeRuleType::Exclude && r.matches(scheme, host, port, path));

    !excluded
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(rt: ScopeRuleType, host: &str, path: Option<&str>, is_regex: bool) -> ScopeRule {
        ScopeRule {
            id: "r1".into(),
            project_id: "p1".into(),
            rule_type: rt,
            scheme: None,
            host_pattern: host.into(),
            port: None,
            path_pattern: path.map(|s| s.into()),
            is_regex,
            enabled: true,
            priority: 0,
        }
    }

    #[test]
    fn exclude_overrides_include_and_supports_glob_and_regex() {
        let rules = vec![
            rule(ScopeRuleType::Include, "*.example.local", None, false),
            rule(ScopeRuleType::Exclude, "logout.example.local", None, false),
            rule(ScopeRuleType::Exclude, r"^api\.example\.local$", Some(r"^/admin/delete"), true),
        ];
        assert!(is_in_scope(&rules, "https", "app.example.local", 443, "/login", false));
        assert!(!is_in_scope(&rules, "https", "logout.example.local", 443, "/", false));
        assert!(is_in_scope(&rules, "https", "api.example.local", 443, "/users", false));
        assert!(!is_in_scope(&rules, "https", "api.example.local", 443, "/admin/delete/1", false));
        assert!(!is_in_scope(&rules, "https", "other.test", 443, "/", false));
    }
}
