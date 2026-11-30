use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const SPEC_MATRIX_VERSION: &str = "1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpecFormatSupport {
    pub format: String,
    pub supported_versions: Vec<String>,
    pub status: String,
    pub security_guarantees: Vec<String>,
    pub known_limitations: Vec<String>,
}

pub fn spec_import_support_matrix() -> Vec<SpecFormatSupport> {
    vec![
        SpecFormatSupport {
            format: "openapi".into(),
            supported_versions: vec!["3.0.x JSON".into(), "3.1.x JSON".into(), "Swagger 2.0 JSON".into()],
            status: "native".into(),
            security_guarantees: vec![
                "Never contacts external HTTP/file $ref URLs during import (external $ref entries are flagged in diagnostics).".into(),
                "Never executes embedded hooks or scripts.".into(),
            ],
            known_limitations: vec![
                "YAML OpenAPI files should be converted to JSON prior to import.".into(),
                "Complex allOf/oneOf/discriminator polymorphism generates a best-effort example object.".into(),
            ],
        },
        SpecFormatSupport {
            format: "postman".into(),
            supported_versions: vec!["Collection v2.1 JSON".into()],
            status: "native".into(),
            security_guarantees: vec![
                "Pre-request and test JavaScript blocks in 'event' arrays are NEVER executed; they are counted and reported in skipped_scripts.".into(),
            ],
            known_limitations: vec![
                "Dynamic Postman sandbox variables (pm.environment.set) are imported as literal {{var}} placeholders.".into(),
            ],
        },
        SpecFormatSupport {
            format: "graphql_introspection".into(),
            supported_versions: vec!["GraphQL Introspection JSON (__schema)".into()],
            status: "native".into(),
            security_guarantees: vec![
                "Pure static schema parsing; never executes remote queries during import.".into(),
            ],
            known_limitations: vec![
                "Generates depth-1 field selections and typed variable placeholders; nested sub-selection tuning is editable in Replay.".into(),
            ],
        },
        SpecFormatSupport {
            format: "wsdl_soap_bruno_insomnia".into(),
            supported_versions: vec![],
            status: "planned".into(),
            security_guarantees: vec![
                "Planned adapters will preserve strict no-XXE and no-script-execution contracts.".into(),
            ],
            known_limitations: vec![
                "Not yet implemented natively; export to OpenAPI JSON or cURL/HAR/Burp XML as a workaround.".into(),
            ],
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedApiRequest {
    pub operation_id: String,
    pub name: String,
    pub protocol: String, // http | graphql
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub raw_request_text: String,
    pub raw_request_base64: String,
    pub auth_hint: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpecImportResult {
    pub format: String,
    pub detected_version: String,
    pub title: String,
    pub requests: Vec<GeneratedApiRequest>,
    pub skipped_operations: Vec<String>,
    pub skipped_scripts: usize,
    pub diagnostics: Vec<String>,
}

fn parse_base_url(raw: &str) -> (String, String, u16, String) {
    let trimmed = raw.trim();
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let s = scheme.to_ascii_lowercase();
        let def_port = if s == "https" { 443 } else { 80 };
        let (auth, base_path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].trim_end_matches('/').to_string()),
            None => (rest, String::new()),
        };
        let (host, port) = if let Some((h, p)) = auth.rsplit_once(':') {
            if let Ok(pn) = p.parse::<u16>() {
                (h.to_string(), pn)
            } else {
                (auth.to_string(), def_port)
            }
        } else {
            (auth.to_string(), def_port)
        };
        (s, host, port, base_path)
    } else {
        ("https".into(), "example.local".into(), 443, String::new())
    }
}

fn resolve_local_ref<'a>(
    root: &'a Value,
    schema: &'a Value,
    diagnostics: &mut Vec<String>,
    depth: usize,
) -> &'a Value {
    if depth > 6 {
        return schema;
    }
    if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str) {
        if !ref_str.starts_with("#/") {
            diagnostics.push(format!(
                "blocked external/non-local $ref '{ref_str}' (never fetches external URLs during import)"
            ));
            return schema;
        }
        let mut cur = root;
        for part in ref_str.trim_start_matches("#/").split('/') {
            let unescaped = part.replace("~1", "/").replace("~0", "~");
            if let Some(next) = cur.get(&unescaped) {
                cur = next;
            } else {
                diagnostics.push(format!("unresolved local $ref '{ref_str}'"));
                return schema;
            }
        }
        return resolve_local_ref(root, cur, diagnostics, depth + 1);
    }
    schema
}

fn sample_value_from_schema(
    root: &Value,
    schema: &Value,
    diagnostics: &mut Vec<String>,
    depth: usize,
) -> Value {
    if depth > 5 {
        return Value::String("sample".into());
    }
    let resolved = resolve_local_ref(root, schema, diagnostics, 0);
    if let Some(ex) = resolved.get("example") {
        return ex.clone();
    }
    if let Some(def) = resolved.get("default") {
        return def.clone();
    }
    if let Some(arr) = resolved.get("enum").and_then(Value::as_array) {
        if let Some(first) = arr.first() {
            return first.clone();
        }
    }
    match resolved.get("type").and_then(Value::as_str) {
        Some("integer") => Value::from(1),
        Some("number") => Value::from(1.0),
        Some("boolean") => Value::from(true),
        Some("array") => {
            let item = resolved
                .get("items")
                .map(|it| sample_value_from_schema(root, it, diagnostics, depth + 1))
                .unwrap_or_else(|| Value::String("item".into()));
            Value::Array(vec![item])
        }
        Some("object") => {
            let mut map = serde_json::Map::new();
            if let Some(props) = resolved.get("properties").and_then(Value::as_object) {
                for (k, v) in props {
                    map.insert(k.clone(), sample_value_from_schema(root, v, diagnostics, depth + 1));
                }
            }
            Value::Object(map)
        }
        _ => {
            if let Some(props) = resolved.get("properties").and_then(Value::as_object) {
                let mut map = serde_json::Map::new();
                for (k, v) in props {
                    map.insert(k.clone(), sample_value_from_schema(root, v, diagnostics, depth + 1));
                }
                Value::Object(map)
            } else {
                match resolved.get("format").and_then(Value::as_str) {
                    Some("email") => Value::String("user@example.local".into()),
                    Some("uuid") => Value::String("00000000-0000-0000-0000-000000000001".into()),
                    Some("date") => Value::String("2026-01-01".into()),
                    Some("date-time") => Value::String("2026-01-01T00:00:00Z".into()),
                    _ => Value::String("sample".into()),
                }
            }
        }
    }
}

/// Import an OpenAPI 3.x or Swagger 2.0 JSON specification into editable raw HTTP requests.
pub fn import_openapi_json(
    raw_json: &str,
    server_override: Option<&str>,
) -> Result<SpecImportResult, String> {
    let doc: Value = serde_json::from_str(raw_json).map_err(|e| format!("invalid OpenAPI JSON: {e}"))?;
    let detected_version = doc
        .get("openapi")
        .and_then(Value::as_str)
        .map(|v| format!("openapi-{v}"))
        .or_else(|| {
            doc.get("swagger")
                .and_then(Value::as_str)
                .map(|v| format!("swagger-{v}"))
        })
        .ok_or_else(|| "JSON document missing required 'openapi' or 'swagger' version field".to_string())?;

    let title = doc
        .get("info")
        .and_then(|i| i.get("title"))
        .and_then(Value::as_str)
        .unwrap_or("Untitled API")
        .to_string();

    let mut diagnostics = Vec::new();
    let default_server = if let Some(ov) = server_override.filter(|s| !s.trim().is_empty()) {
        ov.to_string()
    } else if let Some(s) = doc
        .get("servers")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|x| x.get("url"))
        .and_then(Value::as_str)
    {
        s.to_string()
    } else if let Some(h) = doc.get("host").and_then(Value::as_str) {
        let scheme = doc
            .get("schemes")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .unwrap_or("https");
        let bp = doc.get("basePath").and_then(Value::as_str).unwrap_or("");
        format!("{scheme}://{h}{bp}")
    } else {
        diagnostics.push("spec omitted servers/host; defaulting to https://example.local".into());
        "https://example.local".into()
    };

    let (scheme, host, port, base_path) = parse_base_url(&default_server);
    let host_hdr = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let Some(paths) = doc.get("paths").and_then(Value::as_object) else {
        return Err("OpenAPI document missing 'paths' object".into());
    };

    let http_methods = ["get", "post", "put", "patch", "delete", "head", "options"];
    let mut requests = Vec::new();
    let mut skipped_operations = Vec::new();

    for (path_tpl, path_item) in paths {
        let Some(item_obj) = path_item.as_object() else {
            continue;
        };
        if let Some(ext_ref) = item_obj.get("$ref").and_then(Value::as_str) {
            if !ext_ref.starts_with("#/") {
                diagnostics.push(format!("blocked external path $ref '{ext_ref}' on {path_tpl}"));
                skipped_operations.push(format!("PATH {path_tpl} (external $ref)"));
                continue;
            }
        }
        let shared_params = item_obj
            .get("parameters")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        for (k, op_val) in item_obj {
            let method_low = k.to_ascii_lowercase();
            if !http_methods.contains(&method_low.as_str()) {
                continue;
            }
            let method = method_low.to_ascii_uppercase();
            let op_id = op_val
                .get("operationId")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("{method} {path_tpl}"));

            let mut resolved_path = format!("{base_path}{path_tpl}");
            if !resolved_path.starts_with('/') {
                resolved_path.insert(0, '/');
            }
            let mut query_pairs = Vec::new();
            let mut extra_headers: Vec<(String, String)> = Vec::new();
            let mut cookies: Vec<String> = Vec::new();
            let mut body_str = String::new();
            let mut content_type: Option<String> = None;
            let mut notes = Vec::new();

            let mut all_params = shared_params.clone();
            if let Some(op_params) = op_val.get("parameters").and_then(Value::as_array) {
                all_params.extend(op_params.iter().cloned());
            }

            for p in &all_params {
                let p_res = resolve_local_ref(&doc, p, &mut diagnostics, 0);
                let pname = p_res.get("name").and_then(Value::as_str).unwrap_or("");
                let pin = p_res.get("in").and_then(Value::as_str).unwrap_or("");
                if pname.is_empty() {
                    continue;
                }
                let sample = p_res
                    .get("example")
                    .cloned()
                    .or_else(|| {
                        p_res
                            .get("schema")
                            .map(|sc| sample_value_from_schema(&doc, sc, &mut diagnostics, 0))
                    })
                    .unwrap_or_else(|| Value::String(format!("{{{{{pname}}}}}")));
                let sample_s = match sample {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                match pin {
                    "path" => {
                        resolved_path = resolved_path.replace(&format!("{{{pname}}}"), &sample_s);
                    }
                    "query" => query_pairs.push(format!("{pname}={sample_s}")),
                    "header" => extra_headers.push((pname.to_string(), sample_s)),
                    "cookie" => cookies.push(format!("{pname}={sample_s}")),
                    "body" => {
                        if let Some(sc) = p_res.get("schema") {
                            let val = sample_value_from_schema(&doc, sc, &mut diagnostics, 0);
                            body_str = serde_json::to_string_pretty(&val).unwrap_or_default();
                            content_type = Some("application/json".into());
                        }
                    }
                    other => notes.push(format!("unhandled parameter location '{other}' for '{pname}'")),
                }
            }

            // OpenAPI 3 requestBody
            if let Some(rb) = op_val.get("requestBody") {
                let rb_res = resolve_local_ref(&doc, rb, &mut diagnostics, 0);
                if let Some(content) = rb_res.get("content").and_then(Value::as_object) {
                    if let Some((ct, media)) = content
                        .get("application/json")
                        .map(|m| ("application/json", m))
                        .or_else(|| content.iter().next().map(|(k, v)| (k.as_str(), v)))
                    {
                        content_type = Some(ct.to_string());
                        if let Some(ex) = media.get("example") {
                            body_str = if ct.contains("json") {
                                serde_json::to_string_pretty(ex).unwrap_or_default()
                            } else {
                                ex.as_str().map(str::to_string).unwrap_or_else(|| ex.to_string())
                            };
                        } else if let Some(sc) = media.get("schema") {
                            let val = sample_value_from_schema(&doc, sc, &mut diagnostics, 0);
                            body_str = serde_json::to_string_pretty(&val).unwrap_or_default();
                        }
                    }
                }
            }

            let auth_hint = op_val
                .get("security")
                .or_else(|| doc.get("security"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .and_then(|m| m.keys().next().cloned());
            if let Some(ref scheme_name) = auth_hint {
                extra_headers.push((
                    "Authorization".into(),
                    format!("Bearer {{{{{scheme_name}_token}}}}"),
                ));
            }

            let target = if query_pairs.is_empty() {
                resolved_path.clone()
            } else {
                format!("{resolved_path}?{}", query_pairs.join("&"))
            };
            let mut raw = format!("{method} {target} HTTP/1.1\r\nHost: {host_hdr}\r\n");
            for (hn, hv) in &extra_headers {
                raw.push_str(&format!("{hn}: {hv}\r\n"));
            }
            if !cookies.is_empty() {
                raw.push_str(&format!("Cookie: {}\r\n", cookies.join("; ")));
            }
            if let Some(ref ct) = content_type {
                raw.push_str(&format!("Content-Type: {ct}\r\n"));
            }
            if !body_str.is_empty() {
                raw.push_str(&format!("Content-Length: {}\r\n", body_str.len()));
            }
            raw.push_str("Connection: close\r\n\r\n");
            raw.push_str(&body_str);

            requests.push(GeneratedApiRequest {
                operation_id: op_id.clone(),
                name: op_val
                    .get("summary")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or(op_id),
                protocol: "http".into(),
                method,
                scheme: scheme.clone(),
                host: host.clone(),
                port,
                path: resolved_path,
                raw_request_base64: STANDARD.encode(raw.as_bytes()),
                raw_request_text: raw,
                auth_hint,
                notes,
            });
        }
    }

    Ok(SpecImportResult {
        format: "openapi".into(),
        detected_version,
        title,
        requests,
        skipped_operations,
        skipped_scripts: 0,
        diagnostics,
    })
}

/// Import a Postman Collection v2.1 JSON file without EVER executing embedded pre-request/test scripts.
pub fn import_postman_collection_json(raw_json: &str) -> Result<SpecImportResult, String> {
    let doc: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid Postman JSON: {e}"))?;
    let info = doc
        .get("info")
        .ok_or_else(|| "Postman collection missing 'info' block".to_string())?;
    let title = info
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("Postman Collection")
        .to_string();
    let schema = info
        .get("schema")
        .and_then(Value::as_str)
        .unwrap_or("postman-v2.1")
        .to_string();

    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    if let Some(arr) = doc.get("variable").and_then(Value::as_array) {
        for v in arr {
            if let (Some(k), Some(val)) = (
                v.get("key").and_then(Value::as_str),
                v.get("value").and_then(Value::as_str),
            ) {
                vars.insert(k.to_string(), val.to_string());
            }
        }
    }

    let mut requests = Vec::new();
    let mut skipped_operations = Vec::new();
    let mut skipped_scripts = doc
        .get("event")
        .and_then(Value::as_array)
        .map(|a| a.len())
        .unwrap_or(0);
    let mut diagnostics = Vec::new();

    fn walk_items(
        items: &[Value],
        prefix: &str,
        vars: &BTreeMap<String, String>,
        requests: &mut Vec<GeneratedApiRequest>,
        skipped_operations: &mut Vec<String>,
        skipped_scripts: &mut usize,
    ) {
        for item in items {
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("Request");
            let full_name = if prefix.is_empty() {
                name.to_string()
            } else {
                format!("{prefix} / {name}")
            };
            if let Some(ev) = item.get("event").and_then(Value::as_array) {
                *skipped_scripts += ev.len();
            }
            if let Some(children) = item.get("item").and_then(Value::as_array) {
                walk_items(
                    children,
                    &full_name,
                    vars,
                    requests,
                    skipped_operations,
                    skipped_scripts,
                );
                continue;
            }
            let Some(req) = item.get("request") else {
                skipped_operations.push(format!("{full_name} (no request object)"));
                continue;
            };
            let method = req
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let mut raw_url = match req.get("url") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Object(o)) => o
                    .get("raw")
                    .and_then(Value::as_str)
                    .unwrap_or("https://example.local/")
                    .to_string(),
                _ => {
                    skipped_operations.push(format!("{full_name} (missing URL)"));
                    continue;
                }
            };
            for (k, v) in vars {
                raw_url = raw_url.replace(&format!("{{{{{k}}}}}"), v);
            }
            let (scheme, host, port, base_p) = parse_base_url(&raw_url);
            let target_path = if let Some((_, after)) = raw_url.split_once("://") {
                match after.find('/') {
                    Some(i) => after[i..].to_string(),
                    None => "/".into(),
                }
            } else if base_p.is_empty() {
                "/".into()
            } else {
                base_p
            };
            let path_only = target_path
                .split_once('?')
                .map(|(p, _)| p.to_string())
                .unwrap_or_else(|| target_path.clone());
            let host_hdr = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
            {
                host.clone()
            } else {
                format!("{host}:{port}")
            };

            let mut raw = format!("{method} {target_path} HTTP/1.1\r\nHost: {host_hdr}\r\n");
            let mut has_ct = false;
            if let Some(hdrs) = req.get("header").and_then(Value::as_array) {
                for h in hdrs {
                    if h.get("disabled").and_then(Value::as_bool).unwrap_or(false) {
                        continue;
                    }
                    if let (Some(k), Some(v)) = (
                        h.get("key").and_then(Value::as_str),
                        h.get("value").and_then(Value::as_str),
                    ) {
                        let mut val = v.to_string();
                        for (vk, vv) in vars {
                            val = val.replace(&format!("{{{{{vk}}}}}"), vv);
                        }
                        if k.eq_ignore_ascii_case("content-type") {
                            has_ct = true;
                        }
                        raw.push_str(&format!("{k}: {val}\r\n"));
                    }
                }
            }
            let mut body_str = String::new();
            if let Some(body) = req.get("body").and_then(Value::as_object) {
                let mode = body.get("mode").and_then(Value::as_str).unwrap_or("");
                if mode == "raw" {
                    body_str = body
                        .get("raw")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                } else if mode == "urlencoded" {
                    if let Some(arr) = body.get("urlencoded").and_then(Value::as_array) {
                        let parts: Vec<String> = arr
                            .iter()
                            .filter_map(|e| {
                                let k = e.get("key").and_then(Value::as_str)?;
                                let v = e.get("value").and_then(Value::as_str).unwrap_or("");
                                Some(format!("{k}={v}"))
                            })
                            .collect();
                        body_str = parts.join("&");
                        if !has_ct {
                            raw.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
                        }
                    }
                }
            }
            if !body_str.is_empty() {
                raw.push_str(&format!("Content-Length: {}\r\n", body_str.len()));
            }
            raw.push_str("Connection: close\r\n\r\n");
            raw.push_str(&body_str);

            requests.push(GeneratedApiRequest {
                operation_id: full_name.clone(),
                name: full_name,
                protocol: "http".into(),
                method,
                scheme,
                host,
                port,
                path: path_only,
                raw_request_base64: STANDARD.encode(raw.as_bytes()),
                raw_request_text: raw,
                auth_hint: None,
                notes: Vec::new(),
            });
        }
    }

    if let Some(items) = doc.get("item").and_then(Value::as_array) {
        walk_items(
            items,
            "",
            &vars,
            &mut requests,
            &mut skipped_operations,
            &mut skipped_scripts,
        );
    }
    if skipped_scripts > 0 {
        diagnostics.push(format!(
            "ignored {skipped_scripts} embedded Postman pre-request/test script block(s); scripts are never auto-executed on import"
        ));
    }

    Ok(SpecImportResult {
        format: "postman".into(),
        detected_version: schema,
        title,
        requests,
        skipped_operations,
        skipped_scripts,
        diagnostics,
    })
}

/// Import a GraphQL Introspection JSON response (`__schema` or `data.__schema`) into editable
/// GraphQL query/mutation HTTP requests plus operation inventory.
pub fn import_graphql_introspection_json(
    raw_json: &str,
    endpoint_url: &str,
) -> Result<SpecImportResult, String> {
    let doc: Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("invalid GraphQL introspection JSON: {e}"))?;
    let schema = doc
        .get("data")
        .and_then(|d| d.get("__schema"))
        .or_else(|| doc.get("__schema"))
        .ok_or_else(|| "JSON missing '__schema' or 'data.__schema' object".to_string())?;

    let (scheme, host, port, base_path) = parse_base_url(endpoint_url);
    let path = if base_path.is_empty() {
        "/graphql".to_string()
    } else {
        base_path
    };
    let host_hdr = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let types = schema
        .get("types")
        .and_then(Value::as_array)
        .ok_or_else(|| "GraphQL __schema missing 'types' array".to_string())?;

    let query_type = schema
        .get("queryType")
        .and_then(|q| q.get("name"))
        .and_then(Value::as_str);
    let mutation_type = schema
        .get("mutationType")
        .and_then(|m| m.get("name"))
        .and_then(Value::as_str);
    let sub_type = schema
        .get("subscriptionType")
        .and_then(|s| s.get("name"))
        .and_then(Value::as_str);

    let mut requests = Vec::new();
    let mut diagnostics = Vec::new();

    for (op_kind, root_name_opt) in [
        ("query", query_type),
        ("mutation", mutation_type),
        ("subscription", sub_type),
    ] {
        let Some(root_name) = root_name_opt else {
            continue;
        };
        let Some(root_type) = types
            .iter()
            .find(|t| t.get("name").and_then(Value::as_str) == Some(root_name))
        else {
            diagnostics.push(format!("root type '{root_name}' not found in types[]"));
            continue;
        };
        let Some(fields) = root_type.get("fields").and_then(Value::as_array) else {
            continue;
        };
        for field in fields {
            let Some(fname) = field.get("name").and_then(Value::as_str) else {
                continue;
            };
            let mut arg_defs = Vec::new();
            let mut arg_pass = Vec::new();
            let mut vars_obj = serde_json::Map::new();
            if let Some(args) = field.get("args").and_then(Value::as_array) {
                for a in args {
                    if let Some(aname) = a.get("name").and_then(Value::as_str) {
                        let gql_t = render_gql_type(a.get("type"));
                        arg_defs.push(format!("${aname}: {gql_t}"));
                        arg_pass.push(format!("{aname}: ${aname}"));
                        vars_obj.insert(aname.to_string(), Value::String(format!("{{{{{aname}}}}}")));
                    }
                }
            }
            let sig = if arg_defs.is_empty() {
                String::new()
            } else {
                format!("({})", arg_defs.join(", "))
            };
            let call = if arg_pass.is_empty() {
                fname.to_string()
            } else {
                format!("{fname}({})", arg_pass.join(", "))
            };
            let gql_doc = format!("{op_kind} {fname}Op{sig} {{ {call} {{ __typename }} }}");
            let payload = serde_json::json!({
                "operationName": format!("{fname}Op"),
                "query": gql_doc,
                "variables": vars_obj,
            });
            let body = serde_json::to_string_pretty(&payload).unwrap_or_default();
            let raw = format!(
                "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            requests.push(GeneratedApiRequest {
                operation_id: format!("{op_kind}.{fname}"),
                name: format!("GraphQL {op_kind}: {fname}"),
                protocol: "graphql".into(),
                method: "POST".into(),
                scheme: scheme.clone(),
                host: host.clone(),
                port,
                path: path.clone(),
                raw_request_base64: STANDARD.encode(raw.as_bytes()),
                raw_request_text: raw,
                auth_hint: None,
                notes: if op_kind == "subscription" {
                    vec!["GraphQL subscription operation; execute over WebSocket (PAR-19) or SSE (PAR-03).".into()]
                } else {
                    Vec::new()
                },
            });
        }
    }

    Ok(SpecImportResult {
        format: "graphql_introspection".into(),
        detected_version: "introspection-__schema".into(),
        title: format!("GraphQL ({host}{path})"),
        requests,
        skipped_operations: Vec::new(),
        skipped_scripts: 0,
        diagnostics,
    })
}

fn render_gql_type(t: Option<&Value>) -> String {
    let Some(v) = t else {
        return "String".into();
    };
    let kind = v.get("kind").and_then(Value::as_str).unwrap_or("");
    let name = v.get("name").and_then(Value::as_str);
    match kind {
        "NON_NULL" => format!("{}!", render_gql_type(v.get("ofType"))),
        "LIST" => format!("[{}]", render_gql_type(v.get("ofType"))),
        _ => name.unwrap_or("String").to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openapi_postman_and_graphql_import_generate_requests_and_enforce_safety() {
        // 1. OpenAPI 3.0 with local $ref, external $ref rejection, and auth scheme
        let oapi = r##"{
            "openapi": "3.0.3",
            "info": { "title": "Orders API" },
            "servers": [{ "url": "https://api.shop.local:8443/v1" }],
            "components": {
                "schemas": {
                    "OrderIn": {
                        "type": "object",
                        "properties": {
                            "sku": { "type": "string", "example": "SKU-42" },
                            "qty": { "type": "integer", "default": 2 }
                        }
                    }
                }
            },
            "paths": {
                "/orders/{id}": {
                    "post": {
                        "operationId": "createOrder",
                        "security": [{ "bearerAuth": [] }],
                        "parameters": [
                            { "name": "id", "in": "path", "example": "99" },
                            { "name": "dryRun", "in": "query", "schema": { "type": "boolean" } }
                        ],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/OrderIn" }
                                }
                            }
                        }
                    }
                },
                "/evil": { "$ref": "http://169.254.169.254/latest/meta-data" }
            }
        }"##;
        let res = import_openapi_json(oapi, None).unwrap();
        assert_eq!(res.requests.len(), 1);
        assert_eq!(res.requests[0].host, "api.shop.local");
        assert_eq!(res.requests[0].port, 8443);
        assert!(res.requests[0].raw_request_text.contains("POST /v1/orders/99?dryRun=true HTTP/1.1"));
        assert!(res.requests[0].raw_request_text.contains("SKU-42"));
        assert!(res.requests[0].raw_request_text.contains("Authorization: Bearer {{bearerAuth_token}}"));
        assert_eq!(res.skipped_operations.len(), 1);
        assert!(res.diagnostics.iter().any(|d| d.contains("blocked external")));

        // 2. Postman v2.1 skips embedded scripts safely
        let pm = r#"{
            "info": { "name": "Demo PM", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" },
            "variable": [{ "key": "baseUrl", "value": "http://127.0.0.1:9000" }],
            "event": [{ "listen": "prerequest", "script": { "exec": ["console.log('should never execute')"] } }],
            "item": [{
                "name": "Get Users",
                "event": [{ "listen": "test", "script": { "exec": ["pm.test('ok')"] } }],
                "request": {
                    "method": "GET",
                    "url": "{{baseUrl}}/api/users",
                    "header": [{ "key": "X-Client", "value": "pm" }]
                }
            }]
        }"#;
        let pm_res = import_postman_collection_json(pm).unwrap();
        assert_eq!(pm_res.requests.len(), 1);
        assert_eq!(pm_res.skipped_scripts, 2);
        assert!(pm_res.requests[0].raw_request_text.contains("GET /api/users HTTP/1.1"));
        assert!(pm_res.requests[0].raw_request_text.contains("X-Client: pm"));

        // 3. GraphQL Introspection
        let gql = r#"{
            "data": {
                "__schema": {
                    "queryType": { "name": "Query" },
                    "mutationType": { "name": "Mutation" },
                    "types": [
                        {
                            "name": "Query",
                            "fields": [{
                                "name": "user",
                                "args": [{ "name": "id", "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "ID" } } }]
                            }]
                        },
                        {
                            "name": "Mutation",
                            "fields": [{ "name": "logout", "args": [] }]
                        }
                    ]
                }
            }
        }"#;
        let gql_res = import_graphql_introspection_json(gql, "https://api.local/graphql").unwrap();
        assert_eq!(gql_res.requests.len(), 2);
        assert!(gql_res.requests[0].raw_request_text.contains("$id: ID!"));
        assert_eq!(gql_res.requests[0].protocol, "graphql");
    }
}
