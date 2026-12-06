use flate2::read::{DeflateDecoder, GzDecoder};
use serde::{Deserialize, Serialize};
use std::io::Read;
use thiserror::Error;

pub const DEFAULT_MAX_DECODED_BYTES: usize = 16 * 1024 * 1024;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkedDecodeResult {
    pub body: Vec<u8>,
    pub trailers: Vec<RawHeader>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedBodyView {
    /// A transfer or content decoder failed and the view includes fallback bytes.
    pub decoding_failed: bool,
    pub bytes: Vec<u8>,
    pub truncated: bool,
    pub error: Option<String>,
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

/// Split raw header bytes into `(line_content_without_eol, original_eol_bytes)` tuples
/// without UTF-8 conversion or line-ending normalization.
pub fn split_raw_lines(header_bytes: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < header_bytes.len() {
        if header_bytes[i] == b'\n' {
            if i > start && header_bytes[i - 1] == b'\r' {
                lines.push((&header_bytes[start..i - 1], &header_bytes[i - 1..=i]));
            } else {
                lines.push((&header_bytes[start..i], &header_bytes[i..=i]));
            }
            start = i + 1;
        }
        i += 1;
    }
    if start <= header_bytes.len() {
        lines.push((&header_bytes[start..], b""));
    }
    lines
}

pub fn parse_raw_request(raw: &[u8]) -> Result<ParsedHttpRequest, HttpWireError> {
    if raw.is_empty() {
        return Err(HttpWireError::Empty);
    }
    let (hdr_end, body_offset, _) = find_header_end(raw).ok_or(HttpWireError::IncompleteHeaders)?;
    let raw_lines = split_raw_lines(&raw[..hdr_end]);
    let Some((first_bytes, _)) = raw_lines.first() else {
        return Err(HttpWireError::Empty);
    };
    let first_line = String::from_utf8_lossy(first_bytes);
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
    for &(line_bytes, _) in raw_lines.iter().skip(1) {
        if line_bytes.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(line_bytes);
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
    let raw_lines = split_raw_lines(&raw[..hdr_end]);
    let Some((first_bytes, _)) = raw_lines.first() else {
        return Err(HttpWireError::Empty);
    };
    let first_line = String::from_utf8_lossy(first_bytes);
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
    for &(line_bytes, _) in raw_lines.iter().skip(1) {
        if line_bytes.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(line_bytes);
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

fn ascii_starts_with_ignore_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn split_header_name_value_bytes(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let idx = line.iter().position(|&b| b == b':')?;
    Some((&line[..idx], &line[idx + 1..]))
}

/// Convert proxy absolute-form request target (`GET http://host:port/path HTTP/1.1`)
/// to origin-form (`GET /path HTTP/1.1`) while preserving EVERY other raw wire byte
/// (invalid UTF-8, NULs, unusual line endings, duplicate headers, spacing, and body) verbatim.
/// Also strips hop-by-hop `Proxy-Connection` and `Proxy-Authorization` headers per RFC 9110.
/// Returns `(rewritten_bytes, applied_transform_labels)`.
pub fn rewrite_proxy_request_for_origin_with_trace(raw: &[u8]) -> (Vec<u8>, Vec<String>) {
    let Some((hdr_end, body_offset, _)) = find_header_end(raw) else {
        return (raw.to_vec(), Vec::new());
    };
    let raw_lines = split_raw_lines(&raw[..hdr_end]);
    let Some(&(first_line, first_eol)) = raw_lines.first() else {
        return (raw.to_vec(), Vec::new());
    };

    let mut transforms = Vec::new();
    let mut out = Vec::with_capacity(raw.len());

    // Rewrite only the absolute-form URI span in the start line if present.
    let mut rewritten_first = false;
    if let Some(sp1) = first_line.iter().position(|&b| b == b' ') {
        let after_method = &first_line[sp1 + 1..];
        let (target_bytes, rest_after_target) =
            match after_method.iter().position(|&b| b == b' ') {
                Some(sp2) => (&after_method[..sp2], &after_method[sp2..]),
                None => (after_method, &b""[..]),
            };
        let rest_after_scheme = if ascii_starts_with_ignore_case(target_bytes, b"http://") {
            Some(&target_bytes[7..])
        } else if ascii_starts_with_ignore_case(target_bytes, b"https://") {
            Some(&target_bytes[8..])
        // WebKit sends a plaintext WebSocket handshake to an HTTP proxy as
        // `GET ws://host/path`; the origin expects the path alone.
        } else if ascii_starts_with_ignore_case(target_bytes, b"ws://") {
            Some(&target_bytes[5..])
        } else if ascii_starts_with_ignore_case(target_bytes, b"wss://") {
            Some(&target_bytes[6..])
        } else {
            None
        };
        if let Some(after_scheme) = rest_after_scheme {
            let origin_target: &[u8] = match after_scheme.iter().position(|&b| b == b'/') {
                Some(slash_idx) => &after_scheme[slash_idx..],
                None => b"/",
            };
            out.extend_from_slice(&first_line[..sp1 + 1]);
            out.extend_from_slice(origin_target);
            out.extend_from_slice(rest_after_target);
            rewritten_first = true;
            transforms.push("proxy.absolute_uri_to_origin_form".to_string());
        }
    }
    if !rewritten_first {
        out.extend_from_slice(first_line);
    }

    // Re-emit remaining headers verbatim except hop-by-hop Proxy-Connection / Proxy-Authorization.
    let mut kept_lines: Vec<(&[u8], &[u8])> = Vec::with_capacity(raw_lines.len());
    for &(line, eol) in raw_lines.iter().skip(1) {
        if let Some((name, _)) = split_header_name_value_bytes(line) {
            if name.eq_ignore_ascii_case(b"proxy-connection") {
                transforms.push("proxy.strip_proxy_connection".to_string());
                continue;
            }
            if name.eq_ignore_ascii_case(b"proxy-authorization") {
                transforms.push("proxy.strip_proxy_authorization".to_string());
                continue;
            }
        }
        kept_lines.push((line, eol));
    }

    if !kept_lines.is_empty() {
        out.extend_from_slice(first_eol);
        for (idx, &(line, eol)) in kept_lines.iter().enumerate() {
            out.extend_from_slice(line);
            if idx + 1 < kept_lines.len() {
                out.extend_from_slice(eol);
            }
        }
    }

    // Preserve the exact header terminator and raw body bytes verbatim.
    out.extend_from_slice(&raw[hdr_end..body_offset]);
    out.extend_from_slice(&raw[body_offset..]);
    (out, transforms)
}

pub fn rewrite_proxy_request_for_origin(raw: &[u8]) -> Vec<u8> {
    rewrite_proxy_request_for_origin_with_trace(raw).0
}

/// Recalculate `Content-Length` strictly on raw bytes when requested by the operator.
/// Preserves all other header names, casing, ordering, invalid UTF-8/NUL bytes, line endings,
/// and exact body bytes. Returns `(updated_bytes, changed)`.
pub fn recalculate_content_length_with_trace(raw: &[u8]) -> (Vec<u8>, bool) {
    let Some((hdr_end, body_offset, sep)) = find_header_end(raw) else {
        return (raw.to_vec(), false);
    };
    let body = &raw[body_offset..];
    let raw_lines = split_raw_lines(&raw[..hdr_end]);
    let Some(&(first_line, first_eol)) = raw_lines.first() else {
        return (raw.to_vec(), false);
    };

    let mut saw_cl = false;
    let mut is_chunked = false;
    let mut rebuilt_lines: Vec<(Vec<u8>, &[u8])> = Vec::with_capacity(raw_lines.len() + 1);

    for &(line, eol) in raw_lines.iter().skip(1) {
        if let Some((name, val)) = split_header_name_value_bytes(line) {
            if name.eq_ignore_ascii_case(b"transfer-encoding")
                && String::from_utf8_lossy(val)
                    .to_ascii_lowercase()
                    .contains("chunked")
            {
                is_chunked = true;
            }
            if name.eq_ignore_ascii_case(b"content-length") {
                saw_cl = true;
                let mut cl_line = Vec::with_capacity(name.len() + 24);
                cl_line.extend_from_slice(name);
                cl_line.extend_from_slice(b": ");
                cl_line.extend_from_slice(body.len().to_string().as_bytes());
                rebuilt_lines.push((cl_line, eol));
                continue;
            }
        }
        rebuilt_lines.push((line.to_vec(), eol));
    }

    if !saw_cl && !is_chunked && !body.is_empty() {
        if let Some((_, last_eol)) = rebuilt_lines.last_mut() {
            if last_eol.is_empty() {
                *last_eol = sep;
            }
        }
        let cl_line = format!("Content-Length: {}", body.len()).into_bytes();
        rebuilt_lines.push((cl_line, b""));
    }

    let mut rebuilt = Vec::with_capacity(raw.len() + 32);
    rebuilt.extend_from_slice(first_line);
    if !rebuilt_lines.is_empty() {
        rebuilt.extend_from_slice(if first_eol.is_empty() { sep } else { first_eol });
        for (idx, (line, eol)) in rebuilt_lines.iter().enumerate() {
            rebuilt.extend_from_slice(line);
            if idx + 1 < rebuilt_lines.len() {
                rebuilt.extend_from_slice(if eol.is_empty() { sep } else { eol });
            }
        }
    }
    rebuilt.extend_from_slice(&raw[hdr_end..body_offset]);
    rebuilt.extend_from_slice(body);
    let changed = rebuilt != raw;
    (rebuilt, changed)
}

pub fn recalculate_content_length(raw: &[u8]) -> Vec<u8> {
    recalculate_content_length_with_trace(raw).0
}

/// Decode an HTTP/1.1 chunked body purely for display/inspection/search (never mutates stored wire bytes),
/// preserving any trailing headers present after the `0` chunk.
pub fn decode_chunked_body_detailed(raw_body: &[u8]) -> Result<ChunkedDecodeResult, HttpWireError> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut trailers = Vec::new();
    while pos < raw_body.len() {
        let Some(rel_end) = raw_body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(HttpWireError::InvalidChunked(
                "missing chunk size CRLF".into(),
            ));
        };
        let size_line = String::from_utf8_lossy(&raw_body[pos..pos + rel_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() {
            return Err(HttpWireError::InvalidChunked("empty chunk size".into()));
        }
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpWireError::InvalidChunked(format!("bad chunk size: {size_hex}")))?;
        pos += rel_end + 2;
        if size == 0 {
            // Parse optional trailer header lines terminated by CRLF.
            while pos < raw_body.len() {
                if raw_body[pos..].starts_with(b"\r\n") {
                    break;
                }
                let Some(t_rel) = raw_body[pos..].windows(2).position(|w| w == b"\r\n") else {
                    return Err(HttpWireError::InvalidChunked(
                        "unterminated chunked trailer".into(),
                    ));
                };
                let t_line = String::from_utf8_lossy(&raw_body[pos..pos + t_rel]);
                if let Some((name, value)) = t_line.split_once(':') {
                    trailers.push(RawHeader {
                        name: name.to_string(),
                        value: value.trim_start_matches([' ', '\t']).to_string(),
                    });
                } else if !t_line.is_empty() {
                    trailers.push(RawHeader {
                        name: t_line.to_string(),
                        value: String::new(),
                    });
                }
                pos += t_rel + 2;
            }
            return Ok(ChunkedDecodeResult {
                body: out,
                trailers,
            });
        }
        if pos + size > raw_body.len() {
            return Err(HttpWireError::InvalidChunked(
                "truncated chunk payload".into(),
            ));
        }
        out.extend_from_slice(&raw_body[pos..pos + size]);
        pos += size;
        if !raw_body[pos..].starts_with(b"\r\n") {
            return Err(HttpWireError::InvalidChunked(
                "missing trailing CRLF after chunk payload".into(),
            ));
        }
        pos += 2;
    }
    Err(HttpWireError::InvalidChunked(
        "missing terminating zero-length chunk".into(),
    ))
}

pub fn decode_chunked_body(raw_body: &[u8]) -> Result<Vec<u8>, HttpWireError> {
    decode_chunked_body_detailed(raw_body).map(|r| r.body)
}

fn read_bounded_decoder<R: Read>(
    mut reader: R,
    max_decoded_bytes: usize,
) -> Result<(Vec<u8>, bool), String> {
    let mut limited = (&mut reader).take((max_decoded_bytes as u64).saturating_add(1));
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("decompression failed: {e}"))?;
    if buf.len() > max_decoded_bytes {
        buf.truncate(max_decoded_bytes);
        Ok((buf, true))
    } else {
        Ok((buf, false))
    }
}

// HTTP deflate uses a zlib wrapper, but older servers also send bare DEFLATE.
// Check the wrapper before decoding so a checksum error cannot fall back to raw.
fn inflate_saved_body(input: &[u8], limit: usize) -> Option<(Vec<u8>, bool)> {
    use flate2::{Decompress, FlushDecompress, Status};

    let wrapped = input.get(..2).is_some_and(|header| {
        header[0] & 0x0f == 8
            && header[0] >> 4 <= 7
            && u16::from_be_bytes([header[0], header[1]]) % 31 == 0
    });
    let mut decoder = Decompress::new(wrapped);
    let mut body = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        let start = decoder.total_in() as usize;
        let space = buffer.len().min((limit - body.len()).saturating_add(1));
        let status = decoder
            .decompress(&input[start..], &mut buffer[..space], FlushDecompress::None)
            .ok()?;
        let written = decoder.total_out() as usize - body.len();
        if written > limit - body.len() {
            body.extend_from_slice(&buffer[..limit - body.len()]);
            return Some((body, true));
        }
        body.extend_from_slice(&buffer[..written]);
        if status == Status::StreamEnd {
            return (decoder.total_in() as usize == input.len()).then_some((body, false));
        }
        if decoder.total_in() as usize == start && written == 0 {
            return None;
        }
    }
}

/// Decode a stored representation for the message inspector or passive checks.
pub fn inspected_body_view_bounded(
    raw: &[u8],
    headers: &[RawHeader],
    body_offset: usize,
    max_decoded_bytes: usize,
) -> Result<DecodedBodyView, &'static str> {
    for (name, supported) in [
        ("transfer-encoding", &["chunked"][..]),
        ("content-encoding", &["identity", "gzip", "deflate"][..]),
    ] {
        let mut fields = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name));
        if let Some(header) = fields.next() {
            if fields.next().is_some()
                || !supported
                    .iter()
                    .any(|value| header.value.trim().eq_ignore_ascii_case(value))
            {
                return Err(name);
            }
        }
    }
    Ok(body_view_with_deflate(raw, headers, body_offset, max_decoded_bytes, |input, limit| {
        inflate_saved_body(input, limit).ok_or_else(|| "Invalid or incomplete HTTP deflate stream".to_string())
    }))
}

/// Produce a bounded decompressed body view using the original wire decoder.
/// Always leaves stored `raw` wire bytes completely untouched and bounds decompression
/// independently from compressed input length.
pub fn decoded_body_view_bounded(
    raw: &[u8],
    headers: &[RawHeader],
    body_offset: usize,
    max_decoded_bytes: usize,
) -> DecodedBodyView {
    body_view_with_deflate(raw, headers, body_offset, max_decoded_bytes, |input, limit| {
        read_bounded_decoder(DeflateDecoder::new(input), limit)
    })
}

fn body_view_with_deflate(
    raw: &[u8],
    headers: &[RawHeader],
    body_offset: usize,
    max_decoded_bytes: usize,
    decode_deflate: impl FnOnce(&[u8], usize) -> Result<(Vec<u8>, bool), String>,
) -> DecodedBodyView {
    let slice = if body_offset <= raw.len() {
        &raw[body_offset..]
    } else {
        &[]
    };
    let mut error: Option<String> = None;
    let unchunked = if has_chunked_encoding(headers) {
        match decode_chunked_body_detailed(slice) {
            Ok(res) => res.body,
            Err(e) => {
                error = Some(e.to_string());
                slice.to_vec()
            }
        }
    } else {
        slice.to_vec()
    };

    let enc = header_value(headers, "content-encoding")
        .unwrap_or("")
        .to_ascii_lowercase();
    if enc.contains("gzip") {
        match read_bounded_decoder(GzDecoder::new(unchunked.as_slice()), max_decoded_bytes) {
            Ok((bytes, truncated)) => {
                return DecodedBodyView {
                    decoding_failed: error.is_some(),
                    bytes,
                    truncated,
                    error: if truncated {
                        Some(format!(
                            "decompressed gzip body exceeded limit ({max_decoded_bytes} bytes)"
                        ))
                    } else {
                        error
                    },
                };
            }
            Err(err) => {
                error = Some(err);
            }
        }
    } else if enc.contains("deflate") {
        match decode_deflate(&unchunked, max_decoded_bytes) {
            Ok((bytes, truncated)) => {
                return DecodedBodyView {
                    decoding_failed: error.is_some(),
                    bytes,
                    truncated,
                    error: if truncated {
                        Some(format!(
                            "decompressed deflate body exceeded limit ({max_decoded_bytes} bytes)"
                        ))
                    } else {
                        error
                    },
                };
            }
            Err(err) => {
                error = Some(err);
            }
        }
    }

    if unchunked.len() > max_decoded_bytes {
        DecodedBodyView {
            decoding_failed: error.is_some(),
            bytes: unchunked[..max_decoded_bytes].to_vec(),
            truncated: true,
            error: Some(format!(
                "decoded body view exceeded limit ({max_decoded_bytes} bytes)"
            )),
        }
    } else {
        DecodedBodyView {
            decoding_failed: error.is_some(),
            bytes: unchunked,
            truncated: false,
            error,
        }
    }
}

pub fn decoded_body_view(raw: &[u8], headers: &[RawHeader], body_offset: usize) -> Vec<u8> {
    decoded_body_view_bounded(raw, headers, body_offset, DEFAULT_MAX_DECODED_BYTES).bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn saved_deflate_requires_stream_end_and_bounds_both_formats() {
        use flate2::write::{DeflateEncoder, ZlibEncoder};
        use flate2::Compression;
        use std::io::Write;

        let page = vec![b'a'; 20_000];
        let mut wrapped = ZlibEncoder::new(Vec::new(), Compression::default());
        wrapped.write_all(&page).unwrap();
        let mut raw = DeflateEncoder::new(Vec::new(), Compression::default());
        raw.write_all(&page).unwrap();
        let wrapped = wrapped.finish().unwrap();
        for data in [&wrapped, &raw.finish().unwrap()] {
            for limit in [0, 7, 8192, 19_999, 20_000, 30_000] {
                let (decoded, truncated) = super::inflate_saved_body(data, limit).unwrap();
                assert_eq!(decoded, page[..limit.min(page.len())]);
                assert_eq!(truncated, limit < page.len());
            }
            assert!(super::inflate_saved_body(&data[..data.len() - 1], page.len()).is_none());
            let mut trailing = data.clone();
            trailing.push(0);
            assert!(super::inflate_saved_body(&trailing, page.len()).is_none());
        }
        let mut chunked = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
            wrapped.len()
        ).into_bytes();
        chunked.extend_from_slice(&wrapped);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        let response = parse_raw_response(&chunked).unwrap();
        let view = inspected_body_view_bounded(
            &chunked, &response.headers, response.body_offset, page.len(),
        ).unwrap();
        assert!(!view.decoding_failed);
        assert!(!view.truncated);
        assert_eq!(view.bytes, page);

        let mut corrupt = wrapped;
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(super::inflate_saved_body(&corrupt, page.len()).is_none());
    }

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
    fn recalculate_content_length_preserves_casing_invalid_utf8_and_nuls() {
        let raw = b"POST /submit HTTP/1.1\r\nHoSt: demo\r\nX-Bin: \xff\xfe\x00abc\nX-Dup: 1\r\nX-Dup: 2\r\ncOnTeNt-LeNgTh: 1\r\n\r\n\x00\xff1234567";
        let (updated, changed) = recalculate_content_length_with_trace(raw);
        assert!(changed);
        // Untouched raw header bytes including invalid UTF-8, NUL, and lone \n EOL survive verbatim!
        assert!(updated.windows(14).any(|w| w == b"X-Bin: \xff\xfe\x00abc\n"));
        assert!(updated.windows(17).any(|w| w == b"cOnTeNt-LeNgTh: 9"));
        assert!(updated.ends_with(b"\r\n\r\n\x00\xff1234567"));
    }

    #[test]
    fn decodes_chunked_body_and_trailers_for_view() {
        let chunked = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n";
        let detailed = decode_chunked_body_detailed(chunked).unwrap();
        assert_eq!(detailed.body, b"hello world");
        assert_eq!(detailed.trailers.len(), 1);
        assert_eq!(detailed.trailers[0].name, "X-Trailer");
        assert_eq!(detailed.trailers[0].value, "ok");
    }

    #[test]
    fn bounds_gzip_decompression_independently_of_compressed_size() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![b'A'; 65_536]).unwrap();
        let gz = enc.finish().unwrap();
        assert!(gz.len() < 1024);

        let mut msg = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n".to_vec();
        let body_off = msg.len();
        msg.extend_from_slice(&gz);
        let parsed = parse_raw_response(&msg).unwrap();

        let view = decoded_body_view_bounded(&msg, &parsed.headers, body_off, 1024);
        assert_eq!(view.bytes.len(), 1024);
        assert!(!view.decoding_failed);
        assert!(view.truncated);
        assert!(view.error.as_deref().unwrap().contains("exceeded limit"));
    }

    #[test]
    fn strips_proxy_auth_and_converts_absolute_uri_without_corrupting_binary_headers() {
        let raw = b"GET http://target.local:8080/x?y=1 HTTP/1.1\r\nHost: target.local:8080\r\nProxy-Authorization: Basic ZmFiaWFuOnRhc2sx\r\nX-Bin: \x80\x00\xff\r\nX-Keep: yes\r\n\r\n\x00\xfe";
        let (rewritten, transforms) = rewrite_proxy_request_for_origin_with_trace(raw);
        assert!(rewritten.starts_with(b"GET /x?y=1 HTTP/1.1\r\n"));
        assert!(!rewritten.windows(19).any(|w| w == b"Proxy-Authorization"));
        assert!(rewritten.windows(10).any(|w| w == b"X-Bin: \x80\x00\xff"));
        assert!(rewritten.ends_with(b"\r\n\r\n\x00\xfe"));
        assert_eq!(
            transforms,
            vec![
                "proxy.absolute_uri_to_origin_form".to_string(),
                "proxy.strip_proxy_authorization".to_string()
            ]
        );
    }

    #[test]
    fn converts_absolute_websocket_handshake_targets_to_origin_form() {
        for (target, expected) in [
            ("ws://target.local:8080/socket?room=1", "/socket?room=1"),
            ("WSS://target.local/socket", "/socket"),
            ("ws://target.local", "/"),
        ] {
            let raw = format!("GET {target} HTTP/1.1\r\nHost: target.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
            let (rewritten, transforms) = rewrite_proxy_request_for_origin_with_trace(raw.as_bytes());
            assert!(rewritten.starts_with(format!("GET {expected} HTTP/1.1\r\n").as_bytes()), "{target}");
            assert!(rewritten.ends_with(b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"), "{target}");
            assert_eq!(transforms, vec!["proxy.absolute_uri_to_origin_form".to_string()]);
        }
        // An origin-form path that merely contains the scheme text is left alone.
        let raw = b"GET /redirect?to=ws://other/ HTTP/1.1\r\nHost: target.local\r\n\r\n";
        assert_eq!(rewrite_proxy_request_for_origin_with_trace(raw).0, raw.to_vec());
    }
}
