//! Byte-exact payload builders for upload testing: `multipart/form-data` bodies, ZIP, tar and
//! gzip archives, and a raw HTTP/1.1 request wrapping a built body.
//!
//! Every name, file name and value is written exactly as given, including bytes that a
//! well-behaved client would never send (`../`, absolute paths, NUL, CR/LF, quotes). Builders
//! never touch the network or the file system; they return bytes plus a description of where
//! each part or entry sits, and warnings for anything a receiver is likely to treat as
//! unusual. Deliberately malformed output (LF line endings, a missing final boundary,
//! duplicated parts) is produced only when asked for.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod archive;
pub mod multipart;

pub use archive::{build_archive, ArchiveEntry, ArchiveFormat, ArchiveOptions, ArchiveSpec, BuiltArchive, EntryKind, ZipMethod};
pub use multipart::{build_multipart, BuiltMultipart, LineEnding, MultipartOptions, MultipartPart, MultipartSpec};

/// Default ceiling on a built payload: inputs and output.
pub const DEFAULT_MAX_BUILD_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BuildError {
    #[error("{0}")]
    Invalid(String),
    #[error("the built payload would exceed {0} bytes")]
    TooLarge(usize),
}

pub(crate) fn invalid(msg: impl Into<String>) -> BuildError {
    BuildError::Invalid(msg.into())
}

/// Bytes given in a JSON spec: a plain string (taken as UTF-8 text), or an object with
/// exactly one of `text`, `base64` (standard or URL-safe, padding optional) or `hex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ByteValue {
    Text(String),
    Encoded(EncodedBytes),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncodedBytes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
}

impl Default for ByteValue {
    fn default() -> Self {
        ByteValue::Text(String::new())
    }
}

impl ByteValue {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        match std::str::from_utf8(bytes) {
            Ok(s) => ByteValue::Text(s.to_string()),
            Err(_) => ByteValue::Encoded(EncodedBytes {
                base64: Some(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes)),
                ..EncodedBytes::default()
            }),
        }
    }

    pub fn to_bytes(&self, what: &str) -> Result<Vec<u8>, BuildError> {
        match self {
            ByteValue::Text(s) => Ok(s.as_bytes().to_vec()),
            ByteValue::Encoded(e) => match (&e.text, &e.base64, &e.hex) {
                (Some(t), None, None) => Ok(t.as_bytes().to_vec()),
                (None, Some(b), None) => decode_base64_any(b).ok_or_else(|| invalid(format!("{what}: base64 is not valid"))),
                (None, None, Some(h)) => {
                    let compact: String = h.chars().filter(|c| !c.is_ascii_whitespace() && *c != ':').collect();
                    hex::decode(compact).map_err(|e| invalid(format!("{what}: hex is not valid: {e}")))
                }
                _ => Err(invalid(format!("{what}: give exactly one of text, base64 and hex"))),
            },
        }
    }
}

/// Standard or URL-safe base64, padded or not, whitespace ignored.
pub fn decode_base64_any(text: &str) -> Option<Vec<u8>> {
    let normalized: String = text
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    base64::Engine::decode(&base64::engine::general_purpose::STANDARD_NO_PAD, normalized.trim_end_matches('=')).ok()
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Printable form of arbitrary bytes for descriptions: the UTF-8 text when it is valid and
/// has no control characters, otherwise `None` (callers then also give hex).
pub(crate) fn printable(bytes: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(bytes).ok()?;
    (!s.chars().any(|c| c.is_control())).then(|| s.to_string())
}

/// Text and hex description of a byte string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BytesInfo {
    /// The bytes as text (lossy when not valid UTF-8).
    pub text: String,
    /// Hex, present when the bytes are not plain printable UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
}

impl BytesInfo {
    pub fn of(bytes: &[u8]) -> Self {
        match printable(bytes) {
            Some(text) => BytesInfo { text, hex: None },
            None => BytesInfo { text: String::from_utf8_lossy(bytes).into_owned(), hex: Some(hex::encode(bytes)) },
        }
    }
}

/// Where a raw request is sent, and how it is framed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestSpec {
    /// Default POST.
    #[serde(default)]
    pub method: Option<String>,
    /// `http://host[:port]/path?query` or `https://...`. The request target is the path and
    /// query exactly as written; the Host header is the authority exactly as written.
    pub url: String,
    /// Extra header lines, `Name: value`, written as given. A Host, Content-Type or
    /// Content-Length given here replaces the one the builder would add.
    #[serde(default)]
    pub headers: Vec<String>,
    /// Default HTTP/1.1.
    #[serde(default)]
    pub http_version: Option<String>,
    /// Leave Content-Length out (default false: it is added and matches the body).
    #[serde(default)]
    pub omit_content_length: bool,
}

/// A raw HTTP/1.x request and where to send it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltRequest {
    #[serde(skip)]
    pub raw: Vec<u8>,
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub target: String,
    pub head_length: usize,
}

/// Split an http(s) URL into (tls, host, port, authority, target) without normalizing it.
pub fn split_url(url: &str) -> Result<(bool, String, u16, String, String), BuildError> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(invalid(format!("url must start with http:// or https://: {url:?}")));
    };
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let mut target = rest[end..].to_string();
    if target.is_empty() {
        target = "/".into();
    } else if target.starts_with('?') {
        target.insert(0, '/');
    }
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid(format!("url needs a host and no user information: {url:?}")));
    }
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let close = after.find(']').ok_or_else(|| invalid("unclosed [ in url host"))?;
        let host = after[..close].to_string();
        let port_text = after[close + 1..].strip_prefix(':');
        (host, port_text)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (authority.to_string(), None),
        }
    };
    let port = match port {
        Some(p) => p.parse::<u16>().map_err(|_| invalid(format!("bad port in url: {p:?}")))?,
        None => {
            if tls {
                443
            } else {
                80
            }
        }
    };
    if host.is_empty() {
        return Err(invalid("url host is empty"));
    }
    Ok((tls, host, port, authority.to_string(), target))
}

fn header_name(line: &str) -> String {
    line.split(':').next().unwrap_or("").trim().to_ascii_lowercase()
}

/// Wrap `body` in a raw HTTP/1.x request. Header lines always end with CRLF.
pub fn build_raw_request(spec: &RequestSpec, content_type: Option<&str>, body: &[u8]) -> Result<BuiltRequest, BuildError> {
    let (use_tls, host, port, authority, target) = split_url(&spec.url)?;
    let method = spec.method.as_deref().unwrap_or("POST");
    if method.is_empty() || method.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(invalid(format!("method must be a token: {method:?}")));
    }
    let version = spec.http_version.as_deref().unwrap_or("HTTP/1.1");
    for line in &spec.headers {
        if line.contains('\r') || line.contains('\n') {
            return Err(invalid("a header line may not contain CR or LF; give each header separately"));
        }
        if !line.contains(':') {
            return Err(invalid(format!("header line has no colon: {line:?}")));
        }
    }
    let given: Vec<String> = spec.headers.iter().map(|h| header_name(h)).collect();
    let mut head = format!("{method} {target} {version}\r\n");
    if !given.iter().any(|n| n == "host") {
        head.push_str(&format!("Host: {authority}\r\n"));
    }
    for line in &spec.headers {
        head.push_str(line);
        head.push_str("\r\n");
    }
    if let Some(ct) = content_type {
        if !given.iter().any(|n| n == "content-type") {
            head.push_str(&format!("Content-Type: {ct}\r\n"));
        }
    }
    if !spec.omit_content_length && !given.iter().any(|n| n == "content-length") {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    let head_length = head.len();
    let mut raw = head.into_bytes();
    raw.extend_from_slice(body);
    Ok(BuiltRequest { raw, host, port, use_tls, target, head_length })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_values_take_text_base64_or_hex() {
        assert_eq!(ByteValue::Text("a".into()).to_bytes("x").unwrap(), b"a");
        let v: ByteValue = serde_json::from_str(r#"{"hex":"00 ff"}"#).unwrap();
        assert_eq!(v.to_bytes("x").unwrap(), vec![0, 255]);
        let v: ByteValue = serde_json::from_str(r#"{"base64":"_-8"}"#).unwrap();
        assert_eq!(v.to_bytes("x").unwrap(), vec![0xff, 0xef]);
        let v: ByteValue = serde_json::from_str(r#"{"text":"t","hex":"00"}"#).unwrap();
        assert!(v.to_bytes("x").is_err());
        assert!(serde_json::from_str::<ByteValue>(r#"{"other":"1"}"#).is_err());
        assert_eq!(ByteValue::from_bytes(b"\xff"), ByteValue::Encoded(EncodedBytes { base64: Some("/w==".into()), ..Default::default() }));
    }

    #[test]
    fn urls_split_without_normalization() {
        assert_eq!(split_url("http://127.0.0.1:8081/up/../x?a=%2e").unwrap(), (false, "127.0.0.1".into(), 8081, "127.0.0.1:8081".into(), "/up/../x?a=%2e".into()));
        assert_eq!(split_url("https://h").unwrap(), (true, "h".into(), 443, "h".into(), "/".into()));
        assert_eq!(split_url("http://[::1]:9/p").unwrap().1, "::1");
        assert_eq!(split_url("http://h?q").unwrap().4, "/?q");
        assert!(split_url("ftp://h/").is_err());
        assert!(split_url("http://u@h/").is_err());
        assert!(split_url("http://h:99999/").is_err());
    }

    #[test]
    fn raw_requests_frame_the_body_and_honour_given_headers() {
        let spec = RequestSpec { url: "http://t:81/upload".into(), headers: vec!["X-A: 1".into()], ..Default::default() };
        let r = build_raw_request(&spec, Some("multipart/form-data; boundary=b"), b"\x00body").unwrap();
        assert_eq!(r.raw, b"POST /upload HTTP/1.1\r\nHost: t:81\r\nX-A: 1\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: 5\r\n\r\n\x00body");
        assert_eq!((r.host.as_str(), r.port, r.use_tls), ("t", 81, false));
        assert_eq!(&r.raw[r.head_length..], b"\x00body");
        let spec = RequestSpec {
            method: Some("PUT".into()),
            url: "https://t/a".into(),
            headers: vec!["host: other".into(), "content-type: text/x".into(), "Content-Length: 1".into()],
            ..Default::default()
        };
        let r = build_raw_request(&spec, Some("ignored"), b"abc").unwrap();
        assert_eq!(r.raw, b"PUT /a HTTP/1.1\r\nhost: other\r\ncontent-type: text/x\r\nContent-Length: 1\r\n\r\nabc");
        let spec = RequestSpec { url: "http://t/".into(), omit_content_length: true, ..Default::default() };
        assert_eq!(build_raw_request(&spec, None, b"").unwrap().raw, b"POST / HTTP/1.1\r\nHost: t\r\n\r\n");
        let bad = RequestSpec { url: "http://t/".into(), headers: vec!["X: a\r\nY: b".into()], ..Default::default() };
        assert!(build_raw_request(&bad, None, b"").is_err());
    }
}
