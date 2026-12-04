//! Spidertron’s evidence crosswalk to the OWASP Top 10:2025.
//! Category names: OWASP Foundation, https://top10.owasp.org/2025/ (CC BY 3.0).
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const CATEGORIES: [(&str, &str); 10] = [
    ("A01", "Broken Access Control"),
    ("A02", "Security Misconfiguration"),
    ("A03", "Software Supply Chain Failures"),
    ("A04", "Cryptographic Failures"),
    ("A05", "Injection"),
    ("A06", "Insecure Design"),
    ("A07", "Authentication Failures"),
    ("A08", "Software or Data Integrity Failures"),
    ("A09", "Security Logging and Alerting Failures"),
    ("A10", "Mishandling of Exceptional Conditions"),
];

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RecordedChecks {
    pub completed: usize,
    pub skipped: usize,
    pub incomplete: usize,
    pub error: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HeaderObservations {
    pub signal: u32,
    pub no_signal: u32,
    pub not_applicable: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RuleEvidence {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exported_finding_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_observations: Option<HeaderObservations>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_checks: Option<RecordedChecks>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CategoryEvidence {
    pub id: String,
    pub name: String,
    pub rules: BTreeMap<String, RuleEvidence>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OwaspEvidence {
    pub edition: String,
    pub mapping_version: u32,
    pub source: String,
    pub categories: Vec<CategoryEvidence>,
    pub unmapped_findings: usize,
    pub unmapped_check_entries: usize,
}

impl Default for OwaspEvidence {
    fn default() -> Self {
        Self {
            edition: "OWASP Top 10:2025".into(),
            mapping_version: 1,
            source: "https://top10.owasp.org/2025/".into(),
            categories: CATEGORIES.iter().map(|&(id, name)| CategoryEvidence {
                id: id.into(), name: name.into(), rules: BTreeMap::new(),
            }).collect(),
            unmapped_findings: 0,
            unmapped_check_entries: 0,
        }
    }
}

impl OwaspEvidence {
    /// Match exact, reviewed rule IDs. A broad analyzer name provides no rule-level evidence.
    pub fn rule_mut(&mut self, rule: &str) -> Option<&mut RuleEvidence> {
        let category = match rule {
            "active.unix_path_traversal_read" | "active.windows_path_traversal_read"
            | "active.http_oast_url_fetch" | "active.cors_arbitrary_origin_credentials" => "A01",
            "passive.missing_csp" | "passive.missing_clickjacking_protection"
            | "passive.missing_x_content_type_options" | "passive.empty_csp"
            | "passive.csp_allows_unsafe_inline_script" | "passive.rejected_cookie_attributes"
            | "passive.directory_listing" | "passive.exposed_apache_server_status"
            | "passive.exposed_phpinfo" | "passive.exposed_git_head" | "passive.exposed_git_config"
            | "passive.exposed_git_index" | "passive.exposed_dotenv" | "passive.exposed_web_config"
            | "passive.exposed_htpasswd" | "passive.exposed_actuator_env_value"
            | "passive.exposed_appsettings_credentials" | "passive.exposed_sqlite_database" => "A02",
            "passive.cleartext_cookie" | "passive.cleartext_http" | "passive.cleartext_password_form"
            | "passive.missing_hsts" | "passive.invalid_hsts" | "passive.disabled_hsts"
            | "passive.mixed_content" => "A04",
            "active.boolean_sqli_numeric" | "active.boolean_sqli_string" | "active.pg_time_sqli_numeric"
            | "active.pg_time_sqli_string" | "active.sql_error_anomaly" | "active.reflected_html_marker"
            | "active.template_arithmetic_expression" | "active.posix_shell_arithmetic_output"
            | "active.header_injection_check" => "A05",
            _ => return None,
        };
        let entry = self.categories.iter_mut().find(|row| row.id == category)?;
        Some(entry.rules.entry(rule.to_owned()).or_default())
    }
}
