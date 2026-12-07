//! Versioned public inventory of the active checks that actually execute.
//! An entry describes a bounded signal check, not complete coverage of its
//! vulnerability class or a confirmed exploit.

use serde::{Deserialize, Serialize};

pub const ACTIVE_CHECK_REGISTRY_VERSION: u32 = 27;

#[derive(Debug, Clone, Serialize)]
pub struct ActiveCheckCatalog {
    pub version: u32,
    pub coverage_boundary: &'static str,
    pub checks: Vec<ActiveCheckDescriptor>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActiveCheckDescriptor {
    pub id: &'static str,
    pub status: &'static str,
    pub profile: &'static str,
    pub insertion_point: &'static str,
    pub evidence_type: &'static str,
    pub prerequisites: &'static str,
    pub disposition: &'static str,
    pub upstream_reference: &'static str,
    pub synthetic_fixture: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckCoverageStatus {
    Completed,
    Skipped,
    Incomplete,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveCheckCoverage {
    pub check_id: String,
    pub baseline_exchange_id: String,
    pub insertion_point: String,
    pub status: CheckCoverageStatus,
    pub reason: Option<String>,
    pub probe_exchange_ids: Vec<String>,
    pub finding_ids: Vec<String>,
}

impl ActiveCheckCoverage {
    pub fn new(check_id: &str, baseline_exchange_id: &str, insertion_point: &str) -> Self {
        Self {
            check_id: check_id.into(),
            baseline_exchange_id: baseline_exchange_id.into(),
            insertion_point: insertion_point.into(),
            status: CheckCoverageStatus::Skipped,
            reason: None,
            probe_exchange_ids: Vec::new(),
            finding_ids: Vec::new(),
        }
    }
}

pub fn active_check_catalog() -> ActiveCheckCatalog {
    ActiveCheckCatalog {
        version: ACTIVE_CHECK_REGISTRY_VERSION,
        coverage_boundary: "Only the listed bounded query-value, opted-in recorded URL-encoded POST form-value, JSON string-value or bounded numeric JSON number scalar, Origin-header, Host-header, and X-Forwarded-Host-header signal checks execute. Basic and extended GET/POST baseline checks address up to six validated fields, including repeated query and form names by occurrence; opted-in POST form and JSON strings support the three basic signals, paired string-context and bounded numeric-context Boolean SQL differentials, paired Unix and Windows file-read traversal on path-like fields, paired server-side redirect on destination-like fields, paired template arithmetic, and command-like POSIX shell arithmetic output signal. JSON number scalars support only the numeric Boolean SQL differential in extended audit. The HTTP URL-fetch check also requires a running configured OAST listener and two correlated callbacks. The separately selected intrusive profile adds four bracketed PostgreSQL timing probes on a bounded numeric input, or a bounded string input when no numeric candidate exists, then two Host and two X-Forwarded-Host redirect influence probes on successful GET baselines; ordinary extended audits do not send them. A recorded 403 GET for a file name gets one path-level check that appends an encoded null byte and a permitted extension. An implemented check does not cover its whole issue class or confirm exploitability; unlisted classes have no automatic active check.",
        checks: vec![
            ActiveCheckDescriptor {
                id: "active.reflected_html_marker",
                status: "implemented",
                profile: "basic_active",
                insertion_point: "query_value or opted_in_post_form_or_json_string_value",
                evidence_type: "new unencoded HTML response reflection",
                prerequisites: "recorded response, explicit scope, GET query or opted-in bounded URL-encoded/JSON POST",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/latest/11-Injection/01-Reflected_Cross_Site_Scripting/",
                synthetic_fixture: "active_signals_compare_baselines_on_synthetic_vulnerable_and_fixed_targets",
            },
            ActiveCheckDescriptor {
                id: "active.sql_error_anomaly",
                status: "implemented",
                profile: "basic_active",
                insertion_point: "query_value or opted_in_post_form_or_json_string_value",
                evidence_type: "new database-specific error signature",
                prerequisites: "recorded response, explicit scope, GET query or opted-in bounded URL-encoded/JSON POST",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/latest/11-Injection/04-SQL_Injection/",
                synthetic_fixture: "active_signals_compare_baselines_on_synthetic_vulnerable_and_fixed_targets",
            },
            ActiveCheckDescriptor {
                id: "active.header_injection_check",
                status: "implemented",
                profile: "basic_active",
                insertion_point: "query_value or opted_in_post_form_or_json_string_value",
                evidence_type: "new injected response header",
                prerequisites: "recorded response, explicit scope, GET query or opted-in bounded URL-encoded/JSON POST",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting/",
                synthetic_fixture: "active_signals_compare_baselines_on_synthetic_vulnerable_and_fixed_targets",
            },
            ActiveCheckDescriptor {
                id: "active.boolean_sqli_string",
                status: "implemented",
                profile: "extended_active",
                insertion_point: "first_valued_query_parameter_or_opted_in_post_form_or_json_string_value",
                evidence_type: "two stable true/false string-context response pairs",
                prerequisites: "bounded status-200 GET query or opted-in validated URL-encoded/JSON POST baseline, valued parameter, four additional requests",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/latest/11-Injection/04-SQL_Injection/",
                synthetic_fixture: "extended_audit_confirms_stable_boolean_sql_differentials_on_real_sqlite; extended_boolean_sql_audits_opted_in_recorded_post_form_and_json_values",
            },
            ActiveCheckDescriptor {
                id: "active.unix_path_traversal_read",
                status: "implemented",
                profile: "extended_active",
                insertion_point: "first_valued_path_like_query_parameter_or_opted_in_post_form_or_json_string_value",
                evidence_type: "new bounded Unix passwd-shaped response after a missing-file control",
                prerequisites: "bounded status-200 GET query or opted-in validated URL-encoded/JSON POST baseline, valued path-like field, two additional requests",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/05-Authorization/01-Directory_Traversal_File_Include/",
                synthetic_fixture: "extended_unix_traversal_check_distinguishes_file_read_from_protected_and_static_targets; extended_unix_traversal_audits_opted_in_form_and_json_values; selected_sitemap_post_form_audit_requires_opt_in_and_records_body_probes",
            },
            ActiveCheckDescriptor {
                id: "active.windows_path_traversal_read",
                status: "implemented",
                profile: "extended_active",
                insertion_point: "first_valued_path_like_query_parameter_or_opted_in_post_form_or_json_string_value",
                evidence_type: "new bounded Windows win.ini-shaped response after a missing-file control",
                prerequisites: "bounded status-200 GET query or opted-in validated URL-encoded/JSON POST baseline, valued path-like field, two additional requests",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/05-Authorization/01-Directory_Traversal_File_Include/",
                synthetic_fixture: "extended_windows_traversal_check_distinguishes_file_read_from_controls; extended_unix_traversal_audits_opted_in_form_and_json_values; extended_active_level_runs_from_quickscan_and_selected_sitemap_audit",
            },
            ActiveCheckDescriptor {
                id: "active.cors_arbitrary_origin_credentials",
                status: "implemented",
                profile: "extended_active",
                insertion_point: "origin_request_header",
                evidence_type: "two distinct synthetic origins each receive matching ACAO and exact ACAC true",
                prerequisites: "successful GET or opted-in validated POST baseline, two additional requests, explicit scope",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/11-Client-side/07-Cross_Origin_Resource_Sharing/",
                synthetic_fixture: "extended_cors_check_distinguishes_arbitrary_reflection_from_allowlists_and_invalid_headers; extended_cors_audits_opted_in_recorded_post_forms_and_json",
            },
            ActiveCheckDescriptor {
                id: "active.server_side_open_redirect",
                status: "implemented",
                profile: "extended_active",
                insertion_point: "first_valued_destination_query_parameter_or_opted_in_post_form_or_json_string_value",
                evidence_type: "two distinct synthetic external URLs each returned in one exact 3xx Location header",
                prerequisites: "successful or redirect GET baseline or opted-in validated POST baseline, URL-like field, two additional requests, explicit scope",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/24-Server-side_URL_Redirect/",
                synthetic_fixture: "extended_open_redirect_check_distinguishes_external_targets_from_safe_redirects; extended_open_redirect_audits_opted_in_recorded_post_values; selected_sitemap_post_form_audit_requires_opt_in_and_records_body_probes",
            },
            ActiveCheckDescriptor {
                id: "active.template_arithmetic_expression",
                status: "implemented",
                profile: "extended_active",
                insertion_point: "first_valued_query_parameter_or_opted_in_post_form_or_json_string_value",
                evidence_type: "two distinct marked arithmetic expressions evaluated in raw responses",
                prerequisites: "bounded status-200 GET query or opted-in validated URL-encoded/JSON POST baseline, valued parameter, two additional requests",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/18-Server-side_Template_Injection/",
                synthetic_fixture: "extended_template_expression_check_distinguishes_rendering_from_reflection",
            },
            ActiveCheckDescriptor {
                id: "active.posix_shell_arithmetic_output",
                status: "implemented",
                profile: "extended_active",
                insertion_point: "first_valued_command_like_query_parameter_or_opted_in_post_form_or_json_string_value",
                evidence_type: "two distinct marked POSIX shell arithmetic outputs in raw responses",
                prerequisites: "bounded status-200 GET query or opted-in validated URL-encoded/JSON POST baseline, valued command-like parameter, two additional requests",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/latest/11-Injection/11-Command_Injection/",
                synthetic_fixture: "extended_shell_arithmetic_distinguishes_output_from_reflection_and_fixed_targets",
            },
            ActiveCheckDescriptor {
                id: "active.boolean_sqli_numeric",
                status: "implemented",
                profile: "extended_active",
                insertion_point: "first_bounded_numeric_query_parameter_or_opted_in_post_form_or_json_string_value_or_json_number_value",
                evidence_type: "two stable numeric-context true/false response pairs",
                prerequisites: "bounded status-200 GET query or opted-in validated URL-encoded/JSON POST baseline, bounded signed, decimal, or exponent numeric string or JSON number, four additional requests; JSON number is converted to a JSON string in each probe",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/latest/11-Injection/04-SQL_Injection/",
                synthetic_fixture: "extended_numeric_sql_differential_on_real_sqlite_get_form_and_json; selected_sitemap_json_post_audit_requires_opt_in_and_records_field_probes",
            },
            ActiveCheckDescriptor {
                id: "active.http_oast_url_fetch",
                status: "implemented",
                profile: "extended_active",
                insertion_point: "first_url_fetch_named_get_query_value_or_opted_in_post_form_or_json_string_value",
                evidence_type: "two distinct correlated HTTP callbacks",
                prerequisites: "running configured HTTP callback listener reachable by target, successful baseline, two additional requests, explicit scope",
                disposition: "server_side_fetch_signal_not_internal_ssrf_confirmation",
                upstream_reference: "https://wstg.owasp.org/latest/11-Injection/18-Server-Side_Request_Forgery/",
                synthetic_fixture: "extended_http_oast_url_fetch_confirms_two_callbacks_with_fixed_and_echo_controls",
            },
            ActiveCheckDescriptor {
                id: "active.pg_time_sqli_numeric",
                status: "implemented",
                profile: "intrusive_active",
                insertion_point: "first_bounded_numeric_query_parameter_or_opted_in_post_form_or_json_string_value_or_json_number_value",
                evidence_type: "two delayed PostgreSQL pg_sleep responses versus bracketed controls with matching bodies",
                prerequisites: "bounded status-200 GET query or opted-in validated URL-encoded/JSON POST baseline, four additional requests, timing stable within 400 ms",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/latest/11-Injection/04-SQL_Injection/",
                synthetic_fixture: "intrusive_pg_timing_check_distinguishes_delays_from_fixed_and_noisy_targets",
            },
            ActiveCheckDescriptor {
                id: "active.pg_time_sqli_string",
                status: "implemented",
                profile: "intrusive_active",
                insertion_point: "first_bounded_string_query_parameter_or_opted_in_post_form_or_json_string_value_when_no_numeric_candidate",
                evidence_type: "two delayed PostgreSQL pg_sleep responses versus bracketed controls with matching bodies",
                prerequisites: "bounded status-200 GET query or opted-in validated URL-encoded/JSON POST baseline, no bounded numeric input, four additional requests, timing stable within 400 ms",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/latest/11-Injection/04-SQL_Injection/",
                synthetic_fixture: "intrusive_pg_timing_check_distinguishes_delays_from_fixed_and_noisy_targets",
            },
            ActiveCheckDescriptor {
                id: "active.host_header_redirect_influence",
                status: "implemented",
                profile: "intrusive_active",
                insertion_point: "one_unambiguous_http1_host_header_on_successful_get",
                evidence_type: "two marked Host values produce distinct matching absolute redirect authorities",
                prerequisites: "successful GET baseline, one unambiguous Host header, two additional requests, explicit target scope; marker authorities are never followed",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/stable/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection/",
                synthetic_fixture: "intrusive_host_and_forwarded_redirect_checks_require_two_markers_and_keep_scope",
            },
            ActiveCheckDescriptor {
                id: "active.forwarded_host_redirect_influence",
                status: "implemented",
                profile: "intrusive_active",
                insertion_point: "one_unambiguous_http1_x_forwarded_host_header_on_successful_get",
                evidence_type: "two marked X-Forwarded-Host values produce distinct matching absolute redirect authorities",
                prerequisites: "successful GET baseline, one unambiguous original Host header, zero or one X-Forwarded-Host header, two additional requests, explicit target scope; marker authorities are never followed",
                disposition: "heuristic_signal",
                upstream_reference: "https://wstg.owasp.org/stable/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection/",
                synthetic_fixture: "intrusive_host_and_forwarded_redirect_checks_require_two_markers_and_keep_scope",
            },
            ActiveCheckDescriptor {
                id: "active.null_byte_extension_filter_bypass",
                status: "implemented",
                profile: "basic_active",
                insertion_point: "file_name_of_a_query_free_get_refused_with_403",
                evidence_type: "refused file returned with 200 after an encoded null byte and a permitted extension, with a missing-name control that is not served",
                prerequisites: "recorded 403 GET for a file name, a permitted extension named by the refusal or served beside the file, up to four probes and one control, explicit target scope",
                disposition: "confirmed_with_missing_name_control",
                upstream_reference: "https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/01-Testing_Directory_Traversal_File_Include",
                synthetic_fixture: "quickscan_reports_null_byte_extension_filter_bypass_only_on_vulnerable_file_server",
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalog_is_versioned_and_lists_only_executable_checks() {
        let catalog = active_check_catalog();
        assert_eq!(catalog.version, 27);
        let ids: HashSet<_> = catalog.checks.iter().map(|check| check.id).collect();
        assert_eq!(ids.len(), 17);
        assert!(ids.contains("active.null_byte_extension_filter_bypass"));
        assert!(ids.contains("active.host_header_redirect_influence"));
        assert!(ids.contains("active.forwarded_host_redirect_influence"));
        assert!(ids.contains("active.pg_time_sqli_numeric"));
        assert!(ids.contains("active.pg_time_sqli_string"));
        assert!(ids.contains("active.http_oast_url_fetch"));
        assert!(ids.contains("active.boolean_sqli_string"));
        let boolean = catalog.checks.iter().find(|check|
            check.id == "active.boolean_sqli_string").unwrap();
        assert!(boolean.insertion_point.contains("json_string_value"));
        assert!(ids.contains("active.unix_path_traversal_read"));
        let traversal = catalog.checks.iter().find(|check|
            check.id == "active.unix_path_traversal_read").unwrap();
        assert!(traversal.insertion_point.contains("json_string_value"));
        assert!(ids.contains("active.windows_path_traversal_read"));
        assert!(ids.contains("active.cors_arbitrary_origin_credentials"));
        assert!(ids.contains("active.server_side_open_redirect"));
        let redirect = catalog.checks.iter().find(|check|
            check.id == "active.server_side_open_redirect").unwrap();
        assert!(redirect.insertion_point.contains("json_string_value"));
        assert!(ids.contains("active.template_arithmetic_expression"));
        let template = catalog.checks.iter().find(|check|
            check.id == "active.template_arithmetic_expression").unwrap();
        assert!(template.insertion_point.contains("json_string_value"));
        let shell = catalog.checks.iter().find(|check|
            check.id == "active.posix_shell_arithmetic_output").unwrap();
        assert!(shell.insertion_point.contains("json_string_value"));
        let numeric = catalog.checks.iter().find(|check|
            check.id == "active.boolean_sqli_numeric").unwrap();
        assert!(numeric.insertion_point.contains("json_string_value"));
        assert!(numeric.insertion_point.contains("json_number_value"));
        let oast = catalog.checks.iter().find(|check|
            check.id == "active.http_oast_url_fetch").unwrap();
        assert_eq!(oast.disposition, "server_side_fetch_signal_not_internal_ssrf_confirmation");
        assert!(catalog
            .checks
            .iter()
            .all(|check| check.status == "implemented"
                && !check.synthetic_fixture.is_empty()
                && (check.disposition == "heuristic_signal"
                    || check.disposition == "confirmed_with_missing_name_control"
                    || check.disposition == "server_side_fetch_signal_not_internal_ssrf_confirmation")
                && check
                    .upstream_reference
                    .starts_with("https://wstg.owasp.org/")));
    }
}
