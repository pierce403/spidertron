use crate::codec::{apply_pipeline, CodecOp};
use crate::reporting::{redact_text, RedactionPolicy};
use crate::rewrite::{RewriteDirection, RewriteRule, RewriteTarget};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const WORKFLOW_SCHEMA_VERSION: &str = "1";
pub const MAX_WORKFLOW_NODES: usize = 64;
pub const MAX_WORKFLOW_STEPS: usize = 256;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowKind {
    Conversion,
    Passive,
    CustomCheck,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkflowNodeOp {
    SetVar {
        name: String,
        value: String,
    },
    Transform {
        op: CodecOp,
    },
    RegexReplace {
        pattern: String,
        replacement: String,
    },
    RegexExtract {
        pattern: String,
        #[serde(default = "default_group_one")]
        group: usize,
        var_name: String,
    },
    BranchRegex {
        pattern: String,
        on_match_node: Option<String>,
        on_miss_node: Option<String>,
    },
    AssertRegex {
        pattern: String,
        #[serde(default = "default_true")]
        expected_match: bool,
        #[serde(default)]
        message: String,
    },
    EmitFinding {
        rule_id: String,
        title: String,
        #[serde(default = "default_severity")]
        severity: String,
        #[serde(default = "default_category")]
        category: String,
        #[serde(default = "default_confidence")]
        confidence: String,
        #[serde(default)]
        description: String,
        #[serde(default)]
        remediation: String,
    },
    /// External process execution node; ALWAYS denied unless an extension runtime explicitly grants process capability.
    ShellExec {
        command: String,
    },
}

fn default_group_one() -> usize {
    1
}
fn default_true() -> bool {
    true
}
fn default_severity() -> String {
    "medium".into()
}
fn default_category() -> String {
    "workflow".into()
}
fn default_confidence() -> String {
    "tentative".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowNode {
    pub id: String,
    #[serde(default)]
    pub label: String,
    pub op: WorkflowNodeOp,
    #[serde(default)]
    pub next: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowDefinition {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub id: String,
    #[serde(default)]
    pub project_id: String,
    pub name: String,
    pub kind: WorkflowKind,
    #[serde(default)]
    pub description: String,
    pub entry_node_id: String,
    pub nodes: Vec<WorkflowNode>,
    #[serde(default = "default_max_steps")]
    pub max_steps: usize,
}

fn default_schema_version() -> String {
    WORKFLOW_SCHEMA_VERSION.into()
}
fn default_max_steps() -> usize {
    64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowEmittedFinding {
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub category: String,
    pub confidence: String,
    pub description: String,
    pub evidence: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowStepTrace {
    pub step_index: usize,
    pub node_id: String,
    pub label: String,
    pub input_preview: String,
    pub output_preview: String,
    pub note: String,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowRunResult {
    pub workflow_id: String,
    pub workflow_name: String,
    pub ok: bool,
    pub dry_run: bool,
    pub error: Option<String>,
    pub output_text: String,
    pub variables: BTreeMap<String, String>,
    pub emitted_findings: Vec<WorkflowEmittedFinding>,
    pub trace: Vec<WorkflowStepTrace>,
}

/// Validate workflow schema version, node references, bounds, capability gates, and acyclicity (DAG check).
pub fn validate_workflow(def: &WorkflowDefinition) -> Result<(), String> {
    if def.schema_version != WORKFLOW_SCHEMA_VERSION {
        return Err(format!(
            "incompatible workflow schema_version '{}' (supported: '{}')",
            def.schema_version, WORKFLOW_SCHEMA_VERSION
        ));
    }
    if def.nodes.is_empty() {
        return Err("workflow must define at least one node".into());
    }
    if def.nodes.len() > MAX_WORKFLOW_NODES {
        return Err(format!(
            "workflow has {} nodes, exceeding max {MAX_WORKFLOW_NODES}",
            def.nodes.len()
        ));
    }
    let mut node_map: HashMap<&str, &WorkflowNode> = HashMap::new();
    for n in &def.nodes {
        if n.id.trim().is_empty() {
            return Err("workflow node has empty id".into());
        }
        if node_map.insert(n.id.as_str(), n).is_some() {
            return Err(format!("duplicate workflow node id '{}'", n.id));
        }
    }
    if !node_map.contains_key(def.entry_node_id.as_str()) {
        return Err(format!(
            "entry_node_id '{}' does not match any node",
            def.entry_node_id
        ));
    }

    // Check edges & detect cycles via 3-color DFS (0=unvisited, 1=visiting, 2=visited)
    let mut edges: HashMap<&str, Vec<&str>> = HashMap::new();
    for n in &def.nodes {
        let mut outs = Vec::new();
        if let Some(ref nxt) = n.next {
            if !node_map.contains_key(nxt.as_str()) {
                return Err(format!("node '{}' references unknown next node '{nxt}'", n.id));
            }
            outs.push(nxt.as_str());
        }
        if let WorkflowNodeOp::BranchRegex {
            on_match_node,
            on_miss_node,
            ..
        } = &n.op
        {
            if let Some(ref m) = on_match_node {
                if !node_map.contains_key(m.as_str()) {
                    return Err(format!("branch node '{}' references unknown on_match_node '{m}'", n.id));
                }
                outs.push(m.as_str());
            }
            if let Some(ref m) = on_miss_node {
                if !node_map.contains_key(m.as_str()) {
                    return Err(format!("branch node '{}' references unknown on_miss_node '{m}'", n.id));
                }
                outs.push(m.as_str());
            }
        }
        edges.insert(n.id.as_str(), outs);
    }

    fn dfs<'a>(
        u: &'a str,
        edges: &HashMap<&'a str, Vec<&'a str>>,
        color: &mut HashMap<&'a str, u8>,
    ) -> Result<(), String> {
        color.insert(u, 1);
        if let Some(neighbors) = edges.get(u) {
            for &v in neighbors {
                match color.get(v).copied().unwrap_or(0) {
                    1 => return Err(format!("cycle detected in workflow graph involving node '{v}'")),
                    0 => dfs(v, edges, color)?,
                    _ => {}
                }
            }
        }
        color.insert(u, 2);
        Ok(())
    }

    let mut color: HashMap<&str, u8> = HashMap::new();
    for n in &def.nodes {
        if color.get(n.id.as_str()).copied().unwrap_or(0) == 0 {
            dfs(n.id.as_str(), &edges, &mut color)?;
        }
    }

    Ok(())
}

fn interpolate_vars(template: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = template.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{{{k}}}}}"), v);
    }
    out
}

/// Execute a validated declarative workflow over `input_text` with bounded steps,
/// automatic secret redaction in traces, finding deduplication, and fail-closed shell execution denial.
pub fn execute_workflow(
    def: &WorkflowDefinition,
    input_text: &str,
    initial_vars: BTreeMap<String, String>,
    dry_run: bool,
) -> WorkflowRunResult {
    if let Err(e) = validate_workflow(def) {
        return WorkflowRunResult {
            workflow_id: def.id.clone(),
            workflow_name: def.name.clone(),
            ok: false,
            dry_run,
            error: Some(e),
            output_text: input_text.to_string(),
            variables: initial_vars,
            emitted_findings: Vec::new(),
            trace: Vec::new(),
        };
    }

    let node_map: HashMap<&str, &WorkflowNode> =
        def.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let max_steps = def.max_steps.clamp(1, MAX_WORKFLOW_STEPS);
    let redaction = RedactionPolicy::default();

    let mut current_data = input_text.to_string();
    let mut vars = initial_vars;
    let mut emitted_findings = Vec::new();
    let mut seen_finding_rules = HashSet::new();
    let mut trace = Vec::new();
    let mut cursor: Option<String> = Some(def.entry_node_id.clone());

    for step_index in 0..max_steps {
        let Some(ref nid) = cursor else {
            break;
        };
        let Some(node) = node_map.get(nid.as_str()) else {
            return WorkflowRunResult {
                workflow_id: def.id.clone(),
                workflow_name: def.name.clone(),
                ok: false,
                dry_run,
                error: Some(format!("missing node '{nid}'")),
                output_text: current_data,
                variables: vars,
                emitted_findings,
                trace,
            };
        };

        let (in_red, _) = redact_text(&current_data.chars().take(512).collect::<String>(), &redaction);
        let mut next_cursor = node.next.clone();
        let note: String;

        match &node.op {
            WorkflowNodeOp::SetVar { name, value } => {
                let expanded = interpolate_vars(value, &vars);
                vars.insert(name.clone(), expanded);
                note = format!("set variable '{name}'");
            }
            WorkflowNodeOp::Transform { op } => {
                match apply_pipeline(current_data.as_bytes(), std::slice::from_ref(op)) {
                    Ok(steps) => {
                        if let Some(last) = steps.last() {
                            current_data = last.output_text.clone();
                        }
                        note = format!("applied transform {:?}", op);
                    }
                    Err(e) => {
                        trace.push(WorkflowStepTrace {
                            step_index,
                            node_id: node.id.clone(),
                            label: node.label.clone(),
                            input_preview: in_red,
                            output_preview: String::new(),
                            note: format!("transform failed: {e}"),
                            ok: false,
                        });
                        return WorkflowRunResult {
                            workflow_id: def.id.clone(),
                            workflow_name: def.name.clone(),
                            ok: false,
                            dry_run,
                            error: Some(format!("node '{}' transform failed: {e}", node.id)),
                            output_text: current_data,
                            variables: vars,
                            emitted_findings,
                            trace,
                        };
                    }
                }
            }
            WorkflowNodeOp::RegexReplace {
                pattern,
                replacement,
            } => {
                let re = match Regex::new(pattern) {
                    Ok(r) => r,
                    Err(e) => {
                        return WorkflowRunResult {
                            workflow_id: def.id.clone(),
                            workflow_name: def.name.clone(),
                            ok: false,
                            dry_run,
                            error: Some(format!("node '{}' invalid regex: {e}", node.id)),
                            output_text: current_data,
                            variables: vars,
                            emitted_findings,
                            trace,
                        };
                    }
                };
                let repl = interpolate_vars(replacement, &vars);
                let count = re.find_iter(&current_data).count();
                current_data = re.replace_all(&current_data, repl.as_str()).into_owned();
                note = format!("regex replaced {count} match(es)");
            }
            WorkflowNodeOp::RegexExtract {
                pattern,
                group,
                var_name,
            } => {
                let re = match Regex::new(pattern) {
                    Ok(r) => r,
                    Err(e) => {
                        return WorkflowRunResult {
                            workflow_id: def.id.clone(),
                            workflow_name: def.name.clone(),
                            ok: false,
                            dry_run,
                            error: Some(format!("node '{}' invalid regex: {e}", node.id)),
                            output_text: current_data,
                            variables: vars,
                            emitted_findings,
                            trace,
                        };
                    }
                };
                if let Some(cap) = re.captures(&current_data) {
                    if let Some(m) = cap.get(*group).or_else(|| cap.get(0)) {
                        vars.insert(var_name.clone(), m.as_str().to_string());
                        note = format!("extracted into '{var_name}'");
                    } else {
                        note = "regex matched but group missing".into();
                    }
                } else {
                    note = "no regex match".into();
                }
            }
            WorkflowNodeOp::BranchRegex {
                pattern,
                on_match_node,
                on_miss_node,
            } => {
                let re = match Regex::new(pattern) {
                    Ok(r) => r,
                    Err(e) => {
                        return WorkflowRunResult {
                            workflow_id: def.id.clone(),
                            workflow_name: def.name.clone(),
                            ok: false,
                            dry_run,
                            error: Some(format!("node '{}' invalid regex: {e}", node.id)),
                            output_text: current_data,
                            variables: vars,
                            emitted_findings,
                            trace,
                        };
                    }
                };
                if re.is_match(&current_data) {
                    next_cursor = on_match_node.clone();
                    note = format!("branch matched -> {:?}", next_cursor);
                } else {
                    next_cursor = on_miss_node.clone();
                    note = format!("branch missed -> {:?}", next_cursor);
                }
            }
            WorkflowNodeOp::AssertRegex {
                pattern,
                expected_match,
                message,
            } => {
                let re = match Regex::new(pattern) {
                    Ok(r) => r,
                    Err(e) => {
                        return WorkflowRunResult {
                            workflow_id: def.id.clone(),
                            workflow_name: def.name.clone(),
                            ok: false,
                            dry_run,
                            error: Some(format!("node '{}' invalid regex: {e}", node.id)),
                            output_text: current_data,
                            variables: vars,
                            emitted_findings,
                            trace,
                        };
                    }
                };
                let matched = re.is_match(&current_data);
                if matched != *expected_match {
                    let msg = if message.is_empty() {
                        format!(
                            "assertion failed at node '{}': expected match={expected_match}, got {matched}",
                            node.id
                        )
                    } else {
                        message.clone()
                    };
                    trace.push(WorkflowStepTrace {
                        step_index,
                        node_id: node.id.clone(),
                        label: node.label.clone(),
                        input_preview: in_red,
                        output_preview: String::new(),
                        note: msg.clone(),
                        ok: false,
                    });
                    return WorkflowRunResult {
                        workflow_id: def.id.clone(),
                        workflow_name: def.name.clone(),
                        ok: false,
                        dry_run,
                        error: Some(msg),
                        output_text: current_data,
                        variables: vars,
                        emitted_findings,
                        trace,
                    };
                }
                note = "assertion passed".into();
            }
            WorkflowNodeOp::EmitFinding {
                rule_id,
                title,
                severity,
                category,
                confidence,
                description,
                remediation,
            } => {
                if seen_finding_rules.insert(rule_id.clone()) {
                    let (ev_red, _) = redact_text(
                        &current_data.chars().take(400).collect::<String>(),
                        &redaction,
                    );
                    emitted_findings.push(WorkflowEmittedFinding {
                        rule_id: rule_id.clone(),
                        title: interpolate_vars(title, &vars),
                        severity: severity.clone(),
                        category: category.clone(),
                        confidence: confidence.clone(),
                        description: interpolate_vars(description, &vars),
                        evidence: ev_red,
                        remediation: remediation.clone(),
                    });
                    note = format!("emitted deduplicated finding '{rule_id}'");
                } else {
                    note = format!("deduplicated duplicate finding '{rule_id}'");
                }
            }
            WorkflowNodeOp::ShellExec { command } => {
                let err = format!(
                    "capability denied at node '{}': shell/process execution ('{}') is disabled in core workflows and requires an explicit extension runtime capability",
                    node.id,
                    command.chars().take(48).collect::<String>()
                );
                trace.push(WorkflowStepTrace {
                    step_index,
                    node_id: node.id.clone(),
                    label: node.label.clone(),
                    input_preview: in_red,
                    output_preview: String::new(),
                    note: err.clone(),
                    ok: false,
                });
                return WorkflowRunResult {
                    workflow_id: def.id.clone(),
                    workflow_name: def.name.clone(),
                    ok: false,
                    dry_run,
                    error: Some(err),
                    output_text: current_data,
                    variables: vars,
                    emitted_findings,
                    trace,
                };
            }
        }

        let (out_red, _) = redact_text(&current_data.chars().take(512).collect::<String>(), &redaction);
        trace.push(WorkflowStepTrace {
            step_index,
            node_id: node.id.clone(),
            label: node.label.clone(),
            input_preview: in_red,
            output_preview: out_red,
            note,
            ok: true,
        });
        cursor = next_cursor;
    }

    // Redact any secrets inside returned variables map for safe trace inspection
    let redacted_vars: BTreeMap<String, String> = vars
        .into_iter()
        .map(|(k, v)| {
            let (rv, _) = redact_text(&v, &redaction);
            (k, rv)
        })
        .collect();

    let final_output = if matches!(def.kind, WorkflowKind::Passive | WorkflowKind::CustomCheck) {
        redact_text(&current_data, &redaction).0
    } else {
        current_data
    };

    WorkflowRunResult {
        workflow_id: def.id.clone(),
        workflow_name: def.name.clone(),
        ok: true,
        dry_run,
        error: None,
        output_text: final_output,
        variables: redacted_vars,
        emitted_findings,
        trace,
    }
}

// =========================================================================
// Testable Response-Rewrite Presets (PAR-24)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseRewritePreset {
    pub id: String,
    pub name: String,
    pub description: String,
    pub pattern: String,
    pub replacement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresetPreviewResult {
    pub preset_id: String,
    pub name: String,
    pub before: String,
    pub after: String,
    pub replacements_count: usize,
    pub rewrite_rule: RewriteRule,
}

pub fn list_response_rewrite_presets() -> Vec<ResponseRewritePreset> {
    vec![
        ResponseRewritePreset {
            id: "unhide_form_fields".into(),
            name: "Unhide Hidden Form Fields".into(),
            description: "Converts <input type=\"hidden\"> controls to visible text fields with a data-spdr-unhidden marker.".into(),
            pattern: r#"(?i)(<input\b[^>]*?)\btype\s*=\s*["']?hidden["']?"#.into(),
            replacement: r#"${1}type="text" data-spdr-unhidden="true""#.into(),
        },
        ResponseRewritePreset {
            id: "enable_disabled_fields".into(),
            name: "Enable Disabled / Readonly Form Controls".into(),
            description: "Strips disabled and readonly attributes from HTML form controls so client-disabled inputs can be tested.".into(),
            pattern: r#"(?i)\s+\b(?:disabled|readonly)(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?"#.into(),
            replacement: String::new(),
        },
        ResponseRewritePreset {
            id: "remove_input_limits".into(),
            name: "Remove Client Input Length & Pattern Limits".into(),
            description: "Removes maxlength, minlength, pattern, and required attributes from HTML inputs.".into(),
            pattern: r#"(?i)\s+\b(?:maxlength|minlength|pattern|required)(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?"#.into(),
            replacement: String::new(),
        },
        ResponseRewritePreset {
            id: "suppress_inline_scripts".into(),
            name: "Suppress Inline & External Script Tags".into(),
            description: "Replaces <script> blocks with an HTML comment for static client-side inspection.".into(),
            pattern: r"(?is)<script\b[^>]*>.*?</script>".into(),
            replacement: "<!-- spidertron:script-suppressed -->".into(),
        },
    ]
}

pub fn preview_response_rewrite_preset(
    preset_id: &str,
    project_id: &str,
    sample_html: &str,
) -> Result<PresetPreviewResult, String> {
    let preset = list_response_rewrite_presets()
        .into_iter()
        .find(|p| p.id == preset_id)
        .ok_or_else(|| format!("unknown response rewrite preset '{preset_id}'"))?;
    let re = Regex::new(&preset.pattern).map_err(|e| e.to_string())?;
    let count = re.find_iter(sample_html).count();
    let after = re
        .replace_all(sample_html, preset.replacement.as_str())
        .into_owned();
    let rule = RewriteRule {
        id: format!("preset-{}", preset.id),
        project_id: project_id.to_string(),
        name: preset.name.clone(),
        direction: RewriteDirection::Response,
        target: RewriteTarget::Body,
        match_pattern: preset.pattern,
        replace_value: preset.replacement,
        is_regex: true,
        enabled: true,
        priority: 50,
    };
    Ok(PresetPreviewResult {
        preset_id: preset.id,
        name: preset.name,
        before: sample_html.to_string(),
        after,
        replacements_count: count,
        rewrite_rule: rule,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_executes_branches_dedups_findings_redacts_secrets_and_blocks_cycles_and_shell() {
        // 1. Valid passive workflow: branch on debug header -> extract token -> emit finding (with secret redaction in trace)
        let wf = WorkflowDefinition {
            schema_version: WORKFLOW_SCHEMA_VERSION.into(),
            id: "wf-1".into(),
            project_id: "p1".into(),
            name: "Debug Header Detector".into(),
            kind: WorkflowKind::Passive,
            description: "Detects X-Debug-Mode".into(),
            entry_node_id: "check".into(),
            max_steps: 32,
            nodes: vec![
                WorkflowNode {
                    id: "check".into(),
                    label: "Branch on X-Debug-Mode".into(),
                    op: WorkflowNodeOp::BranchRegex {
                        pattern: r"(?i)X-Debug-Mode:\s*true".into(),
                        on_match_node: Some("emit1".into()),
                        on_miss_node: None,
                    },
                    next: None,
                },
                WorkflowNode {
                    id: "emit1".into(),
                    label: "Emit debug finding".into(),
                    op: WorkflowNodeOp::EmitFinding {
                        rule_id: "wf.debug_mode".into(),
                        title: "Debug mode enabled".into(),
                        severity: "medium".into(),
                        category: "misconfiguration".into(),
                        confidence: "medium".into(),
                        description: "X-Debug-Mode header enabled".into(),
                        remediation: "Disable debug mode in production".into(),
                    },
                    next: Some("emit_dup".into()),
                },
                WorkflowNode {
                    id: "emit_dup".into(),
                    label: "Duplicate emit should deduplicate".into(),
                    op: WorkflowNodeOp::EmitFinding {
                        rule_id: "wf.debug_mode".into(),
                        title: "Debug mode enabled".into(),
                        severity: "medium".into(),
                        category: "misconfiguration".into(),
                        confidence: "medium".into(),
                        description: "dup".into(),
                        remediation: "dup".into(),
                    },
                    next: None,
                },
            ],
        };

        let sample = "HTTP/1.1 200 OK\r\nX-Debug-Mode: true\r\nAuthorization: Bearer SUPERSECRET999\r\n\r\nok";
        let res = execute_workflow(&wf, sample, BTreeMap::new(), false);
        assert!(res.ok, "err={:?}", res.error);
        assert_eq!(res.emitted_findings.len(), 1); // deduplicated!
        assert!(!res.emitted_findings[0].evidence.contains("SUPERSECRET999"));
        assert!(res.trace.iter().all(|t| !t.input_preview.contains("SUPERSECRET999")));

        // 2. Cycle rejected statically!
        let cyclic = WorkflowDefinition {
            schema_version: WORKFLOW_SCHEMA_VERSION.into(),
            id: "wf-cyc".into(),
            project_id: "p1".into(),
            name: "Cyclic".into(),
            kind: WorkflowKind::Conversion,
            description: String::new(),
            entry_node_id: "a".into(),
            max_steps: 10,
            nodes: vec![
                WorkflowNode {
                    id: "a".into(),
                    label: "A".into(),
                    op: WorkflowNodeOp::SetVar { name: "x".into(), value: "1".into() },
                    next: Some("b".into()),
                },
                WorkflowNode {
                    id: "b".into(),
                    label: "B".into(),
                    op: WorkflowNodeOp::SetVar { name: "y".into(), value: "2".into() },
                    next: Some("a".into()),
                },
            ],
        };
        let err = validate_workflow(&cyclic).unwrap_err();
        assert!(err.contains("cycle"), "err={err}");

        // 3. Incompatible schema version rejected!
        let mut bad_ver = wf.clone();
        bad_ver.schema_version = "99".into();
        assert!(validate_workflow(&bad_ver).unwrap_err().contains("incompatible"));

        // 4. ShellExec denied cleanly!
        let shell_wf = WorkflowDefinition {
            schema_version: WORKFLOW_SCHEMA_VERSION.into(),
            id: "wf-sh".into(),
            project_id: "p1".into(),
            name: "Shell".into(),
            kind: WorkflowKind::Conversion,
            description: String::new(),
            entry_node_id: "sh".into(),
            max_steps: 10,
            nodes: vec![WorkflowNode {
                id: "sh".into(),
                label: "Exec".into(),
                op: WorkflowNodeOp::ShellExec { command: "id".into() },
                next: None,
            }],
        };
        let sh_res = execute_workflow(&shell_wf, "hi", BTreeMap::new(), true);
        assert!(!sh_res.ok);
        assert!(sh_res.error.unwrap().contains("capability denied"));
    }

    #[test]
    fn response_rewrite_presets_transform_forms_and_scripts_with_before_after_preview() {
        let html = r#"<form><input type="hidden" name="role" value="user"><input name="code" disabled maxlength="4" pattern="[0-9]+"><script>alert(1)</script></form>"#;

        let p1 = preview_response_rewrite_preset("unhide_form_fields", "p1", html).unwrap();
        assert_eq!(p1.replacements_count, 1);
        assert!(p1.after.contains(r#"type="text" data-spdr-unhidden="true""#));

        let p2 = preview_response_rewrite_preset("enable_disabled_fields", "p1", &p1.after).unwrap();
        assert!(!p2.after.contains("disabled"));

        let p3 = preview_response_rewrite_preset("remove_input_limits", "p1", &p2.after).unwrap();
        assert!(!p3.after.contains("maxlength"));
        assert!(!p3.after.contains("pattern"));

        let p4 = preview_response_rewrite_preset("suppress_inline_scripts", "p1", &p3.after).unwrap();
        assert!(!p4.after.contains("<script>"));
        assert!(p4.after.contains("spidertron:script-suppressed"));
    }
}
