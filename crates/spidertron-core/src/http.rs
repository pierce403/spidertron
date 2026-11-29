use flate2::read::{DeflateDecoder, GzDecoder};
use serde::{Deserialize, Serialize};
use std::io::Read;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HttpWireError {
    #[error("empty HTTP message")]
    Empty,
    #[error("incomplete header block")]
    IncompleteHeaders,
    #[error("malformed start line: {0}")]
    MalformedStartLine(String),
    #[error("invalid chunked framing: {0}")]
    InvalidChunked(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RawHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedHttpRequest {
    pub method: String,
    pub target: String,
    pub path: String,
    pub query: String,
    pub version: String,
    pub headers: Vec<RawHeader>,
    pub body_offset: usize,
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedHttpResponse {
    pub version: String,
    pub status_code: u16,
    pub reason: String,
    pub headers: Vec<RawHeader>,
    pub body_offset: usize,
    pub raw: Vec<u8>,
}

/// Find the byte offset immediately after the header terminator (`\r\n\r\n` or `\n\n`).
/// Returns `(header_end_exclusive_of_sep, body_start_offset, line_sep)`.
pub fn find_header_end(buf: &[u8]) -> Option<(usize, usize, &'static [u8])> {
    for i in 0..buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, i + 4, b"\r\n"));
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some((i, i + 2, b"\n"));
        }
    }
    None
}

pub fn parse_raw_request(raw: &[u8]) -> Result<ParsedHttpRequest, HttpWireError> {
    if raw.is_empty() {
        return Err(HttpWireError::Empty);
    }
    let (hdr_end, body_offset, _) = find_header_end(raw).ok_or(HttpWireError::IncompleteHeaders)?;
    let header_block = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut lines = header_block.split('\n');
    let first_line = lines
        .next()
        .ok_or(HttpWireError::Empty)?
        .trim_end_matches('\r');
    let mut parts = first_line.splitn(3, ' ');
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| HttpWireError::MalformedStartLine(first_line.to_string()))?
        .to_string();
    let target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| HttpWireError::MalformedStartLine(first_line.to_string()))?
        .to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();

    let mut headers = Vec::new();
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push(RawHeader {
                name: name.to_string(),
                value: value.trim_start_matches([' ', '\t']).to_string(),
            });
        } else {
            // Preserve malformed header lines faithfully instead of dropping them
            headers.push(RawHeader {
                name: line.to_string(),
                value: String::new(),
            });
        }
    }

    let (path, query) = split_target_path_query(&target);

    Ok(ParsedHttpRequest {
        method,
        target,
        path,
        query,
        version,
        headers,
        body_offset,
        raw: raw.to_vec(),
    })
}

pub fn parse_raw_response(raw: &[u8]) -> Result<ParsedHttpResponse, HttpWireError> {
    if raw.is_empty() {
        return Err(HttpWireError::Empty);
    }
    let (hdr_end, body_offset, _) = find_header_end(raw).ok_or(HttpWireError::IncompleteHeaders)?;
    let header_block = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut lines = header_block.split('\n');
    let first_line = lines
        .next()
        .ok_or(HttpWireError::Empty)?
        .trim_end_matches('\r');
    let mut parts = first_line.splitn(3, ' ');
    let version = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| HttpWireError::MalformedStartLine(first_line.to_string()))?
        .to_string();
    let status_str = parts
        .next()
        .ok_or_else(|| HttpWireError::MalformedStartLine(first_line.to_string()))?;
    let status_code = status_str
        .parse::<u16>()
        .map_err(|_| HttpWireError::MalformedStartLine(first_line.to_string()))?;
    let reason = parts.next().unwrap_or("").to_string();

    let mut headers = Vec::new();
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push(RawHeader {
                name: name.to_string(),
                value: value.trim_start_matches([' ', '\t']).to_string(),
            });
        } else {
            headers.push(RawHeader {
                name: line.to_string(),
                value: String::new(),
            });
        }
    }

    Ok(ParsedHttpResponse {
        version,
        status_code,
        reason,
        headers,
        body_offset,
        raw: raw.to_vec(),
    })
}

pub fn split_target_path_query(target: &str) -> (String, String) {
    // Strip scheme://authority if proxy absolute-form URI
    let path_and_query = if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => "/",
        }
    } else {
        target
    };
    match path_and_query.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (path_and_query.to_string(), String::new()),
    }
}

/// Parse host and optional port from a Host header or authority string (supports IPv6 `[::1]:8080`).
pub fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return (host.to_string(), port);
        }
    }
    (trimmed.to_string(), default_port)
}

pub fn header_value<'a>(headers: &'a [RawHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

pub fn has_chunked_encoding(headers: &[RawHeader]) -> bool {
    headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("transfer-encoding")
            && h.value.to_ascii_lowercase().contains("chunked")
    })
}

pub fn content_length_value(headers: &[RawHeader]) -> Option<usize> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-length"))
        .and_then(|h| h.value.trim().parse::<usize>().ok())
}

pub fn is_websocket_upgrade(headers: &[RawHeader]) -> bool {
    let has_upgrade = headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("upgrade") && h.value.eq_ignore_ascii_case("websocket")
    });
    let has_conn = headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("connection")
            && h.value.to_ascii_lowercase().contains("upgrade")
    });
    has_upgrade && has_conn
}

/// Convert proxy absolute-form request target (`GET http://host:port/path HTTP/1.1`)
/// to origin-form (`GET /path HTTP/1.1`) while preserving all headers and raw body bytes verbatim.
/// Also strips hop-by-hop `Proxy-Connection` and `Proxy-Authorization` headers per RFC 9110.
pub fn rewrite_proxy_request_for_origin(raw: &[u8]) -> Vec<u8> {
    let Some((hdr_end, body_offset, sep)) = find_header_end(raw) else {
        return raw.to_vec();
    };
    let header_text = String::from_utf8_lossy(&raw[..hdr_end]);
    let sep_str = if sep == b"\r\n" { "\r\n" } else { "\n" };
    let mut lines = header_text.split('\n');
    let Some(first_raw) = lines.next() else {
        return raw.to_vec();
    };
    let first = first_raw.trim_end_matches('\r');
    let mut parts = first.splitn(3, ' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    let new_target = if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => "/",
        }
    } else {
        target
    };

    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(format!("{method} {new_target} {version}").as_bytes());
    for line_raw in lines {
        let line = line_raw.trim_end_matches('\r');
        if let Some((name, _)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("proxy-connection")
                || name.eq_ignore_ascii_case("proxy-authorization")
            {
                continue;
            }
        }
        out.extend_from_slice(sep_str.as_bytes());
        out.extend_from_slice(line.as_bytes());
    }
    out.extend_from_slice(sep_str.as_bytes());
    out.extend_from_slice(sep_str.as_bytes());
    out.extend_from_slice(&raw[body_offset..]);
    out
}

/// Recalculate `Content-Length` strictly when requested by the operator (e.g., Replay / Intercept
/// with `auto_content_length = true`). Preserves all other header names, casing, ordering, and body bytes.
pub fn recalculate_content_length(raw: &[u8]) -> Vec<u8> {
    let Some((hdr_end, body_offset, sep)) = find_header_end(raw) else {
        return raw.to_vec();
    };
    let body = &raw[body_offset..];
    let sep_str = if sep == b"\r\n" { "\r\n" } else { "\n" };
    let header_text = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut lines = header_text.split('\n');
    let Some(first_raw) = lines.next() else {
        return raw.to_vec();
    };

    let mut rebuilt = Vec::with_capacity(raw.len() + 32);
    rebuilt.extend_from_slice(first_raw.trim_end_matches('\r').as_bytes());

    let mut saw_cl = false;
    let mut is_chunked = false;
    let mut collected_lines: Vec<String> = Vec::new();
    for line_raw in lines {
        let line = line_raw.trim_end_matches('\r');
        if let Some((name, val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            if name.eq_ignore_ascii_case("content-length") {
                saw_cl = true;
                collected_lines.push(format!("{name}: {}", body.len()));
                continue;
            }
        }
        collected_lines.push(line.to_string());
    }

    // Do not inject Content-Length if Transfer-Encoding: chunked is present and there was no CL
    if !saw_cl && !is_chunked && !body.is_empty() {
        collected_lines.push(format!("Content-Length: {}", body.len()));
    }

    for l in collected_lines {
        rebuilt.extend_from_slice(sep_str.as_bytes());
        rebuilt.extend_from_slice(l.as_bytes());
    }
    rebuilt.extend_from_slice(sep_str.as_bytes());
    rebuilt.extend_from_slice(sep_str.as_bytes());
    rebuilt.extend_from_slice(body);
    rebuilt
}

/// Decode an HTTP/1.1 chunked body purely for display/inspection/search (never mutates stored wire bytes).
pub fn decode_chunked_body(raw_body: &[u8]) -> Result<Vec<u8>, HttpWireError> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < raw_body.len() {
        let Some(rel_end) = raw_body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(HttpWireError::InvalidChunked("missing chunk size CRLF".into()));
        };
        let size_line = String::from_utf8_lossy(&raw_body[pos..pos + rel_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpWireError::InvalidChunked(format!("bad chunk size: {size_hex}")))?;
        pos += rel_end + 2;
        if size == 0 {
            break;
        }
        if pos + size > raw_body.len() {
            return Err(HttpWireError::InvalidChunked("truncated chunk payload".into()));
        }
        out.extend_from_slice(&raw_body[pos..pos + size]);
        pos += size;
        if raw_body[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

/// Produce a decoded/decompressed body view for pretty inspection & passive scanning.
/// Always leaves stored `raw` wire bytes completely untouched.
pub fn decoded_body_view(raw: &[u8], headers: &[RawHeader], body_offset: usize) -> Vec<u8> {
    let slice = if body_offset <= raw.len() {
        &raw[body_offset..]
    } else {
        &[]
    };
    let unchunked = if has_chunked_encoding(headers) {
        decode_chunked_body(slice).unwrap_or_else(|_| slice.to_vec())
    } else {
        slice.to_vec()
    };
    let enc = header_value(headers, "content-encoding")
        .unwrap_or("")
        .to_ascii_lowercase();
    if enc.contains("gzip") {
        let mut dec = GzDecoder::new(unchunked.as_slice());
        let mut buf = Vec::new();
        if dec.read_to_end(&mut buf).is_ok() {
            return buf;
        }
    } else if enc.contains("deflate") {
        let mut dec = DeflateDecoder::new(unchunked.as_slice());
        let mut buf = Vec::new();
        if dec.read_to_end(&mut buf).is_ok() {
            return buf;
        }
    }
    unchunked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_duplicate_and_odd_cased_headers() {
        let raw = b"POST /api/test?a=1&b=2 HTTP/1.1\r\nHost: example.local\r\nx-CuStOm: One\r\nx-CuStOm: Two\r\nContent-Length: 5\r\n\r\nhello";
        let parsed = parse_raw_request(raw).unwrap();
        assert_eq!(parsed.method, "POST");
        assert_eq!(parsed.path, "/api/test");
        assert_eq!(parsed.query, "a=1&b=2");
        assert_eq!(parsed.headers.len(), 4);
        assert_eq!(parsed.headers[1].name, "x-CuStOm");
        assert_eq!(parsed.headers[1].value, "One");
        assert_eq!(parsed.headers[2].name, "x-CuStOm");
        assert_eq!(parsed.headers[2].value, "Two");
        assert_eq!(&parsed.raw[parsed.body_offset..], b"hello");
    }

    #[test]
    fn recalculate_content_length_preserves_casing() {
        let raw = b"POST /submit HTTP/1.1\r\nHoSt: demo\r\ncOnTeNt-LeNgTh: 1\r\n\r\n123456789";
        let updated = recalculate_content_length(raw);
        let text = String::from_utf8(updated).unwrap();
        assert!(text.contains("HoSt: demo"));
        assert!(text.contains("cOnTeNt-LeNgTh: 9"));
        assert!(text.ends_with("\r\n\r\n123456789"));
    }

    #[test]
    fn decodes_chunked_body_for_view() {
        let chunked = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let decoded = decode_chunked_body(chunked).unwrap();
        assert_eq!(decoded, b"hello world");
    }

    #[test]
    fn strips_proxy_auth_and_converts_absolute_uri() {
        let raw = b"GET http://target.local:8080/x?y=1 HTTP/1.1\r\nHost: target.local:8080\r\nProxy-Authorization: Basic ZmFiaWFuOnRhc2sx\r\nX-Keep: yes\r\n\r\n";
        let rewritten = rewrite_proxy_request_for_origin(raw);
        let s = String::from_utf8(rewritten).unwrap();
        assert!(s.starts_with("GET /x?y=1 HTTP/1.1\r\n"));
        assert!(!s.contains("Proxy-Authorization"));
        assert!(s.contains("X-Keep: yes"));
    }
}
