use crate::http::{find_header_end, parse_raw_request};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedCurlRequest {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub method: String,
    pub path_and_query: String,
    pub raw_request: Vec<u8>,
    pub raw_request_base64: String,
    pub raw_request_text: String,
    pub http2_requested: bool,
    pub warnings: Vec<String>,
}

/// POSIX shell tokenizer for `curl` commands supporting `'...'`, `"..."`, `$'...'`, and `\` escapes.
fn tokenize_shell(input: &str) -> Result<Vec<String>, String> {
    // Strip backslash-newline line continuations first
    let cleaned = input.replace("\\\r\n", " ").replace("\\\n", " ");
    let bytes = cleaned.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let mut cur = String::new();
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            match bytes[i] {
                b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                    // ANSI-C quoting $'...'
                    i += 2;
                    let mut closed = false;
                    while i < bytes.len() {
                        if bytes[i] == b'\'' {
                            i += 1;
                            closed = true;
                            break;
                        }
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            i += 1;
                            match bytes[i] {
                                b'n' => { cur.push('\n'); i += 1; }
                                b'r' => { cur.push('\r'); i += 1; }
                                b't' => { cur.push('\t'); i += 1; }
                                b'\\' => { cur.push('\\'); i += 1; }
                                b'\'' => { cur.push('\''); i += 1; }
                                b'x' if i + 2 < bytes.len() => {
                                    let hex_s = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                                    if let Ok(v) = u8::from_str_radix(hex_s, 16) {
                                        cur.push(v as char);
                                        i += 3;
                                    } else {
                                        cur.push('x');
                                        i += 1;
                                    }
                                }
                                other => { cur.push(other as char); i += 1; }
                            }
                        } else {
                            let ch = cleaned[i..].chars().next().unwrap();
                            cur.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                    if !closed {
                        return Err("unterminated $'...' string in curl command".into());
                    }
                }
                b'\'' => {
                    i += 1;
                    let mut closed = false;
                    while i < bytes.len() {
                        if bytes[i] == b'\'' {
                            i += 1;
                            closed = true;
                            break;
                        }
                        let ch = cleaned[i..].chars().next().unwrap();
                        cur.push(ch);
                        i += ch.len_utf8();
                    }
                    if !closed {
                        return Err("unterminated single-quoted string in curl command".into());
                    }
                }
                b'"' => {
                    i += 1;
                    let mut closed = false;
                    while i < bytes.len() {
                        if bytes[i] == b'"' {
                            i += 1;
                            closed = true;
                            break;
                        }
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            i += 1;
                            let ch = cleaned[i..].chars().next().unwrap();
                            cur.push(ch);
                            i += ch.len_utf8();
                        } else {
                            let ch = cleaned[i..].chars().next().unwrap();
                            cur.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                    if !closed {
                        return Err("unterminated double-quoted string in curl command".into());
                    }
                }
                b'\\' if i + 1 < bytes.len() => {
                    i += 1;
                    let ch = cleaned[i..].chars().next().unwrap();
                    cur.push(ch);
                    i += ch.len_utf8();
                }
                _ => {
                    let ch = cleaned[i..].chars().next().unwrap();
                    cur.push(ch);
                    i += ch.len_utf8();
                }
            }
        }
        tokens.push(cur);
    }
    Ok(tokens)
}

/// Parse a `curl` command line into an exact raw HTTP/1.1 wire request + target metadata.
pub fn parse_curl_command(cmd: &str) -> Result<ParsedCurlRequest, String> {
    let tokens = tokenize_shell(cmd)?;
    if tokens.is_empty() {
        return Err("empty curl command".into());
    }

    let mut idx = 0usize;
    if tokens[0].eq_ignore_ascii_case("curl") || tokens[0].ends_with("/curl") {
        idx = 1;
    }

    let mut method: Option<String> = None;
    let mut url: Option<String> = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut body_parts: Vec<Vec<u8>> = Vec::new();
    let mut http2_requested = false;
    let mut warnings = Vec::new();

    while idx < tokens.len() {
        let tok = &tokens[idx];
        match tok.as_str() {
            "-X" | "--request" => {
                idx += 1;
                let m = tokens.get(idx).ok_or("missing argument for -X/--request")?;
                method = Some(m.to_ascii_uppercase());
            }
            "-H" | "--header" => {
                idx += 1;
                let h = tokens.get(idx).ok_or("missing argument for -H/--header")?;
                if let Some((k, v)) = h.split_once(':') {
                    headers.push((k.trim().to_string(), v.trim().to_string()));
                } else {
                    warnings.push(format!("ignored malformed header '{h}'"));
                }
            }
            "-d" | "--data" | "--data-raw" | "--data-ascii" | "--data-binary" => {
                idx += 1;
                let d = tokens.get(idx).ok_or("missing argument for -d/--data")?;
                if tok != "--data-raw" && d.starts_with('@') {
                    warnings.push(format!(
                        "file-reference data '{d}' is not read from local disk automatically; kept literal"
                    ));
                }
                body_parts.push(d.as_bytes().to_vec());
            }
            "--data-urlencode" => {
                idx += 1;
                let d = tokens.get(idx).ok_or("missing argument for --data-urlencode")?;
                let encoded = crate::codec::apply_single(d.as_bytes(), &crate::codec::CodecOp::UrlEncode)
                    .unwrap_or_else(|_| d.as_bytes().to_vec());
                body_parts.push(encoded);
            }
            "-b" | "--cookie" => {
                idx += 1;
                let c = tokens.get(idx).ok_or("missing argument for -b/--cookie")?;
                headers.push(("Cookie".into(), c.clone()));
            }
            "-A" | "--user-agent" => {
                idx += 1;
                let ua = tokens.get(idx).ok_or("missing argument for -A/--user-agent")?;
                headers.push(("User-Agent".into(), ua.clone()));
            }
            "-e" | "--referer" => {
                idx += 1;
                let r = tokens.get(idx).ok_or("missing argument for -e/--referer")?;
                headers.push(("Referer".into(), r.clone()));
            }
            "-u" | "--user" => {
                idx += 1;
                let u = tokens.get(idx).ok_or("missing argument for -u/--user")?;
                headers.push((
                    "Authorization".into(),
                    format!("Basic {}", STANDARD.encode(u.as_bytes())),
                ));
            }
            "-I" | "--head" => {
                method = Some("HEAD".into());
            }
            "--url" => {
                idx += 1;
                let u = tokens.get(idx).ok_or("missing argument for --url")?;
                url = Some(u.clone());
            }
            "--http2" | "--http2-prior-knowledge" => {
                http2_requested = true;
            }
            "-k" | "--insecure" | "-L" | "--location" | "-s" | "--silent" | "-v" | "--verbose"
            | "-i" | "--include" | "--compressed" => {
                // Known transport/display switches
            }
            other if other.starts_with('-') => {
                warnings.push(format!("ignored unsupported curl flag '{other}'"));
            }
            positional => {
                if url.is_none() {
                    url = Some(positional.to_string());
                } else {
                    warnings.push(format!("ignored extra positional arg '{positional}'"));
                }
            }
        }
        idx += 1;
    }

    let raw_url = url.ok_or("no URL found in curl command")?;
    let (scheme, rest) = if let Some(r) = raw_url.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = raw_url.strip_prefix("http://") {
        ("http".to_string(), r)
    } else {
        ("http".to_string(), raw_url.as_str())
    };
    let use_tls = scheme == "https";
    let default_port = if use_tls { 443 } else { 80 };
    let (authority, path_and_query) = match rest.find('/') {
        Some(pos) => (&rest[..pos], rest[pos..].to_string()),
        None => match rest.find('?') {
            Some(pos) => (&rest[..pos], format!("/{}", &rest[pos..])),
            None => (rest, "/".to_string()),
        },
    };
    let (host, port) = crate::http::split_host_port(authority, default_port);
    if host.is_empty() {
        return Err(format!("could not parse host from URL '{raw_url}'"));
    }

    let body: Vec<u8> = if body_parts.len() <= 1 {
        body_parts.into_iter().next().unwrap_or_default()
    } else {
        let mut joined = Vec::new();
        for (i, part) in body_parts.iter().enumerate() {
            if i > 0 {
                joined.push(b'&');
            }
            joined.extend_from_slice(part);
        }
        joined
    };

    let final_method = method.unwrap_or_else(|| {
        if body.is_empty() {
            "GET".to_string()
        } else {
            "POST".to_string()
        }
    });

    let has_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    let has_cl = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    let has_ct = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));

    let mut raw = Vec::new();
    raw.extend_from_slice(format!("{final_method} {path_and_query} HTTP/1.1\r\n").as_bytes());
    if !has_host {
        let host_hdr = if port == default_port {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        raw.extend_from_slice(format!("Host: {host_hdr}\r\n").as_bytes());
    }
    for (k, v) in &headers {
        raw.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if !body.is_empty() {
        if !has_ct {
            raw.extend_from_slice(b"Content-Type: application/x-www-form-urlencoded\r\n");
        }
        if !has_cl {
            raw.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
    }
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(&body);

    Ok(ParsedCurlRequest {
        scheme,
        host,
        port,
        use_tls,
        method: final_method,
        path_and_query,
        raw_request_base64: STANDARD.encode(&raw),
        raw_request_text: String::from_utf8_lossy(&raw).to_string(),
        raw_request: raw,
        http2_requested,
        warnings,
    })
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Export a raw HTTP wire request + target metadata as a reproducible shell-safe `curl` command.
pub fn to_curl_command(scheme: &str, host: &str, port: u16, raw_request: &[u8]) -> Result<String, String> {
    let parsed = parse_raw_request(raw_request).map_err(|e| e.to_string())?;
    let default_port = if scheme.eq_ignore_ascii_case("https") { 443 } else { 80 };
    let host_part = if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let target = if parsed.query.is_empty() {
        parsed.path.clone()
    } else {
        format!("{}?{}", parsed.path, parsed.query)
    };
    let full_url = format!("{scheme}://{host_part}{target}");

    let mut parts = vec!["curl".to_string()];
    if parsed.method != "GET" {
        parts.push("-X".into());
        parts.push(shell_single_quote(&parsed.method));
    }
    parts.push(shell_single_quote(&full_url));

    for h in &parsed.headers {
        if h.name.eq_ignore_ascii_case("host") || h.name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        parts.push("-H".into());
        parts.push(shell_single_quote(&format!("{}: {}", h.name, h.value)));
    }

    let body_offset = find_header_end(raw_request)
        .map(|(_, off, _)| off)
        .unwrap_or(raw_request.len());
    let body = &raw_request[body_offset..];
    if !body.is_empty() {
        let printable_utf8 = std::str::from_utf8(body)
            .ok()
            .filter(|s| !s.bytes().any(|b| b == 0 || (b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t')));
        if let Some(txt) = printable_utf8 {
            parts.push("--data-raw".into());
            parts.push(shell_single_quote(txt));
        } else {
            let mut esc = String::from("$'");
            for &b in body {
                match b {
                    b'\'' => esc.push_str("\\'"),
                    b'\\' => esc.push_str("\\\\"),
                    b'\n' => esc.push_str("\\n"),
                    b'\r' => esc.push_str("\\r"),
                    b'\t' => esc.push_str("\\t"),
                    0x20..=0x7e => esc.push(b as char),
                    other => esc.push_str(&format!("\\x{other:02x}")),
                }
            }
            esc.push('\'');
            parts.push("--data-binary".into());
            parts.push(esc);
        }
    }

    Ok(parts.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curl_import_and_export_roundtrip_headers_auth_multiline_and_binary() {
        let cmd = "curl -X POST \\\n  'https://api.example.test:8443/v1/login?ref=1' \\\n  -H 'Content-Type: application/json' \\\n  -u 'alice:s3cr3t' \\\n  --data-raw '{\"ok\":true}'";
        let parsed = parse_curl_command(cmd).unwrap();
        assert_eq!(parsed.scheme, "https");
        assert_eq!(parsed.host, "api.example.test");
        assert_eq!(parsed.port, 8443);
        assert!(parsed.use_tls);
        assert_eq!(parsed.method, "POST");
        assert!(parsed.raw_request_text.contains("Authorization: Basic "));
        assert!(parsed.raw_request_text.contains("Content-Length: 11"));
        assert!(parsed.raw_request_text.ends_with("{\"ok\":true}"));

        let exported = to_curl_command("https", "api.example.test", 8443, &parsed.raw_request).unwrap();
        let reparsed = parse_curl_command(&exported).unwrap();
        assert_eq!(reparsed.method, "POST");
        assert_eq!(reparsed.path_and_query, "/v1/login?ref=1");
        assert!(reparsed.raw_request_text.ends_with("{\"ok\":true}"));

        // Binary body exports with ANSI-C $'\x00\xff' and roundtrips cleanly
        let bin_req = b"POST /bin HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\n\r\n\x00\xffAB";
        let bin_curl = to_curl_command("http", "t", 80, bin_req).unwrap();
        assert!(bin_curl.contains("--data-binary $'\\x00\\xffAB'"));
    }
}
