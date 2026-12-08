use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use flate2::read::{DeflateDecoder, GzDecoder};
use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use thiserror::Error;

pub const DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("decode failed: {0}")]
    Decode(String),
    #[error("invalid UTF-8: {0}")]
    Utf8(String),
    #[error("decoded output exceeded configured limit ({limit} bytes)")]
    OutputLimitExceeded { limit: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CodecOp {
    UrlEncode,
    UrlDecode,
    Base64Encode,
    Base64Decode,
    Base64UrlEncode,
    Base64UrlDecode,
    HexEncode,
    HexDecode,
    HtmlEncode,
    HtmlDecode,
    GzipCompress,
    GzipDecompress,
    DeflateCompress,
    DeflateDecompress,
    UnicodeEscape,
    UnicodeUnescape,
    Md5,
    Sha1,
    Sha256,
    JwtDecode,
    Hexdump,
    Rot13,
    Rot47,
    Base32Encode,
    Base32Decode,
    Z85Encode,
    Z85Decode,
    /// Key and IV are hex. They are accepted but never serialized back, so a stored or
    /// returned pipeline does not carry them.
    AesCbcEncrypt {
        #[serde(skip_serializing, default)]
        key_hex: String,
        #[serde(skip_serializing, default)]
        iv_hex: String,
        #[serde(default)]
        padding: crate::codec_ext::CbcPadding,
    },
    AesCbcDecrypt {
        #[serde(skip_serializing, default)]
        key_hex: String,
        #[serde(skip_serializing, default)]
        iv_hex: String,
        #[serde(default)]
        padding: crate::codec_ext::CbcPadding,
    },
    /// Input: decimal numbers separated by commas or spaces. Output: the hash.
    HashidsEncode {
        #[serde(default)]
        salt: String,
        #[serde(default)]
        min_length: usize,
        #[serde(default = "default_hashids_alphabet")]
        alphabet: String,
    },
    /// Input: a hash. Output: the decoded numbers separated by commas.
    HashidsDecode {
        #[serde(default)]
        salt: String,
        #[serde(default)]
        min_length: usize,
        #[serde(default = "default_hashids_alphabet")]
        alphabet: String,
    },
}

fn default_hashids_alphabet() -> String {
    crate::codec_ext::HASHIDS_DEFAULT_ALPHABET.to_string()
}

fn hex_param(name: &str, value: &str) -> Result<Vec<u8>, CodecError> {
    let compact: String = value.chars().filter(|c| !c.is_ascii_whitespace() && *c != ':').collect();
    hex::decode(compact).map_err(|_| CodecError::Decode(format!("aes-cbc: {name} must be hexadecimal")))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodecStepResult {
    pub op: CodecOp,
    pub output_text: String,
    pub output_base64: String,
    pub byte_len: usize,
}

pub fn apply_pipeline(input: &[u8], ops: &[CodecOp]) -> Result<Vec<CodecStepResult>, CodecError> {
    apply_pipeline_bounded(input, ops, DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES)
}

pub fn apply_pipeline_bounded(
    input: &[u8],
    ops: &[CodecOp],
    max_output_bytes: usize,
) -> Result<Vec<CodecStepResult>, CodecError> {
    let mut current = input.to_vec();
    let mut steps = Vec::with_capacity(ops.len());
    for op in ops {
        current = apply_single_bounded(&current, op, max_output_bytes)?;
        steps.push(CodecStepResult {
            op: op.clone(),
            output_text: String::from_utf8_lossy(&current).to_string(),
            output_base64: STANDARD.encode(&current),
            byte_len: current.len(),
        });
    }
    Ok(steps)
}

fn read_bounded<R: Read>(mut reader: R, max_bytes: usize) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| CodecError::Decode(e.to_string()))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(CodecError::OutputLimitExceeded { limit: max_bytes });
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

pub fn apply_single(input: &[u8], op: &CodecOp) -> Result<Vec<u8>, CodecError> {
    apply_single_bounded(input, op, DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES)
}

pub fn apply_single_bounded(
    input: &[u8],
    op: &CodecOp,
    max_output_bytes: usize,
) -> Result<Vec<u8>, CodecError> {
    match op {
        CodecOp::UrlEncode => {
            let mut out = String::with_capacity(input.len() * 3);
            for &b in input {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    out.push(b as char);
                } else {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            Ok(out.into_bytes())
        }
        CodecOp::UrlDecode => {
            let mut out = Vec::with_capacity(input.len());
            let mut i = 0;
            while i < input.len() {
                if input[i] == b'%' && i + 2 < input.len() {
                    let h = std::str::from_utf8(&input[i + 1..i + 3])
                        .map_err(|e| CodecError::Decode(e.to_string()))?;
                    let byte = u8::from_str_radix(h, 16)
                        .map_err(|e| CodecError::Decode(format!("invalid hex %{h}: {e}")))?;
                    out.push(byte);
                    i += 3;
                } else if input[i] == b'+' {
                    out.push(b' ');
                    i += 1;
                } else {
                    out.push(input[i]);
                    i += 1;
                }
            }
            Ok(out)
        }
        CodecOp::Base64Encode => Ok(STANDARD.encode(input).into_bytes()),
        CodecOp::Base64Decode => {
            let cleaned: Vec<u8> = input
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            STANDARD
                .decode(&cleaned)
                .map_err(|e| CodecError::Decode(e.to_string()))
        }
        CodecOp::Base64UrlEncode => Ok(URL_SAFE_NO_PAD.encode(input).into_bytes()),
        CodecOp::Base64UrlDecode => {
            let cleaned: Vec<u8> = input
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
                .collect();
            URL_SAFE_NO_PAD
                .decode(&cleaned)
                .map_err(|e| CodecError::Decode(e.to_string()))
        }
        CodecOp::HexEncode => Ok(hex::encode(input).into_bytes()),
        CodecOp::HexDecode => {
            let cleaned: String = String::from_utf8_lossy(input)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            hex::decode(&cleaned).map_err(|e| CodecError::Decode(e.to_string()))
        }
        CodecOp::HtmlEncode => {
            let s = String::from_utf8_lossy(input);
            let mut out = String::with_capacity(s.len());
            for ch in s.chars() {
                match ch {
                    '&' => out.push_str("&amp;"),
                    '<' => out.push_str("&lt;"),
                    '>' => out.push_str("&gt;"),
                    '"' => out.push_str("&quot;"),
                    '\'' => out.push_str("&#x27;"),
                    _ => out.push(ch),
                }
            }
            Ok(out.into_bytes())
        }
        CodecOp::HtmlDecode => {
            let s = String::from_utf8_lossy(input)
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&#x27;", "'")
                .replace("&#39;", "'")
                .replace("&amp;", "&");
            Ok(s.into_bytes())
        }
        CodecOp::GzipCompress => {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(input)
                .map_err(|e| CodecError::Decode(e.to_string()))?;
            enc.finish().map_err(|e| CodecError::Decode(e.to_string()))
        }
        CodecOp::GzipDecompress => {
            let dec = GzDecoder::new(input);
            read_bounded(dec, max_output_bytes)
        }
        CodecOp::DeflateCompress => {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(input)
                .map_err(|e| CodecError::Decode(e.to_string()))?;
            enc.finish().map_err(|e| CodecError::Decode(e.to_string()))
        }
        CodecOp::DeflateDecompress => {
            let dec = DeflateDecoder::new(input);
            read_bounded(dec, max_output_bytes)
        }
        CodecOp::UnicodeEscape => {
            let s = String::from_utf8_lossy(input);
            let mut out = String::new();
            for ch in s.chars() {
                let code = ch as u32;
                if code <= 0xFFFF {
                    out.push_str(&format!("\\u{code:04x}"));
                } else {
                    out.push_str(&format!("\\u{{{code:x}}}"));
                }
            }
            Ok(out.into_bytes())
        }
        CodecOp::UnicodeUnescape => {
            let s = String::from_utf8_lossy(input);
            let mut out = String::new();
            let chars: Vec<char> = s.chars().collect();
            let mut i = 0;
            while i < chars.len() {
                if chars[i] == '\\' && i + 1 < chars.len() && chars[i + 1] == 'u' {
                    if i + 2 < chars.len() && chars[i + 2] == '{' {
                        if let Some(end_rel) = chars[i + 3..].iter().position(|&c| c == '}') {
                            let hex_s: String = chars[i + 3..i + 3 + end_rel].iter().collect();
                            let cp = u32::from_str_radix(&hex_s, 16)
                                .map_err(|e| CodecError::Decode(e.to_string()))?;
                            let c = char::from_u32(cp)
                                .ok_or_else(|| CodecError::Decode("invalid codepoint".into()))?;
                            out.push(c);
                            i += 4 + end_rel;
                            continue;
                        }
                    } else if i + 5 < chars.len() {
                        let hex_s: String = chars[i + 2..i + 6].iter().collect();
                        if let Ok(cp) = u32::from_str_radix(&hex_s, 16) {
                            if let Some(c) = char::from_u32(cp) {
                                out.push(c);
                                i += 6;
                                continue;
                            }
                        }
                    }
                }
                out.push(chars[i]);
                i += 1;
            }
            Ok(out.into_bytes())
        }
        CodecOp::Md5 => Ok(hex::encode(Md5::digest(input)).into_bytes()),
        CodecOp::Sha1 => Ok(hex::encode(Sha1::digest(input)).into_bytes()),
        CodecOp::Sha256 => Ok(hex::encode(Sha256::digest(input)).into_bytes()),
        CodecOp::JwtDecode => {
            let raw = String::from_utf8_lossy(input).trim().to_string();
            let parts: Vec<&str> = raw.split('.').collect();
            if parts.len() < 2 {
                return Err(CodecError::Decode("expected JWT with at least header.payload".into()));
            }
            let header_bytes = URL_SAFE_NO_PAD
                .decode(parts[0].trim_end_matches('='))
                .map_err(|e| CodecError::Decode(format!("invalid JWT header: {e}")))?;
            let payload_bytes = URL_SAFE_NO_PAD
                .decode(parts[1].trim_end_matches('='))
                .map_err(|e| CodecError::Decode(format!("invalid JWT payload: {e}")))?;
            let header: serde_json::Value = serde_json::from_slice(&header_bytes)
                .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&header_bytes).into()));
            let payload: serde_json::Value = serde_json::from_slice(&payload_bytes)
                .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&payload_bytes).into()));
            let sig = parts.get(2).copied().unwrap_or("");
            let formatted = serde_json::to_string_pretty(&serde_json::json!({
                "header": header,
                "payload": payload,
                "signature": sig,
            }))
            .map_err(|e| CodecError::Decode(e.to_string()))?;
            Ok(formatted.into_bytes())
        }
        CodecOp::Hexdump => Ok(format_hexdump(input).into_bytes()),
        CodecOp::Rot13 => Ok(crate::codec_ext::rot13(input)),
        CodecOp::Rot47 => Ok(crate::codec_ext::rot47(input)),
        CodecOp::Base32Encode => Ok(crate::codec_ext::base32_encode(input)),
        CodecOp::Base32Decode => crate::codec_ext::base32_decode(input),
        CodecOp::Z85Encode => crate::codec_ext::z85_encode(input),
        CodecOp::Z85Decode => crate::codec_ext::z85_decode(input),
        CodecOp::AesCbcEncrypt { key_hex, iv_hex, padding } => crate::codec_ext::aes_cbc_encrypt(
            input,
            &hex_param("key_hex", key_hex)?,
            &hex_param("iv_hex", iv_hex)?,
            *padding,
        ),
        CodecOp::AesCbcDecrypt { key_hex, iv_hex, padding } => crate::codec_ext::aes_cbc_decrypt(
            input,
            &hex_param("key_hex", key_hex)?,
            &hex_param("iv_hex", iv_hex)?,
            *padding,
        ),
        CodecOp::HashidsEncode { salt, min_length, alphabet } => {
            let hashids = crate::codec_ext::Hashids::new(salt, *min_length, alphabet)?;
            Ok(hashids.encode(&crate::codec_ext::parse_number_list(input)?).into_bytes())
        }
        CodecOp::HashidsDecode { salt, min_length, alphabet } => {
            let hashids = crate::codec_ext::Hashids::new(salt, *min_length, alphabet)?;
            let text = std::str::from_utf8(input)
                .map_err(|_| CodecError::Decode("hashids: the hash is not text".into()))?;
            let numbers = hashids.decode(text.trim());
            if numbers.is_empty() {
                return Err(CodecError::Decode(
                    "hashids: not a valid hash for this salt, minimum length and alphabet".into(),
                ));
            }
            Ok(numbers.iter().map(u64::to_string).collect::<Vec<_>>().join(",").into_bytes())
        }
    }
}

pub fn format_hexdump(data: &[u8]) -> String {
    let mut out = String::new();
    for (row, chunk) in data.chunks(16).enumerate() {
        let offset = row * 16;
        out.push_str(&format!("{offset:08x}  "));
        for i in 0..16 {
            if i == 8 {
                out.push(' ');
            }
            if let Some(&b) = chunk.get(i) {
                out.push_str(&format!("{b:02x} "));
            } else {
                out.push_str("   ");
            }
        }
        out.push_str(" |");
        for &b in chunk {
            let c = if (0x20..=0x7e).contains(&b) { b as char } else { '.' };
            out.push(c);
        }
        out.push_str("|\n");
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartDecodeLayer {
    pub depth: usize,
    pub detected_encoding: String,
    pub decode_op: CodecOp,
    pub encode_op: Option<CodecOp>,
    pub output_text: String,
    pub output_base64: String,
    pub byte_len: usize,
    pub is_valid_utf8: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartDecodeResult {
    pub original_base64: String,
    pub layers: Vec<SmartDecodeLayer>,
    pub final_text: String,
    pub final_base64: String,
    pub reverse_ops: Vec<CodecOp>,
    pub stopped_reason: Option<String>,
}

fn looks_like_printable_utf8_or_magic(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if bytes.len() >= 3 && bytes[0] == 0x1f && bytes[1] == 0x8b && bytes[2] == 0x08 {
        return true;
    }
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let total = s.chars().count();
    if total == 0 {
        return false;
    }
    let printable = s
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .count();
    printable * 100 >= total * 85
}

fn has_valid_percent_escape(bytes: &[u8]) -> bool {
    bytes.windows(3).any(|w| {
        w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit()
    })
}

fn looks_like_jwt(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let trimmed = s.trim();
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3 || parts[0].len() < 4 || parts[1].len() < 4 {
        return false;
    }
    let Ok(h) = URL_SAFE_NO_PAD.decode(parts[0].trim_end_matches('=')) else {
        return false;
    };
    let Ok(p) = URL_SAFE_NO_PAD.decode(parts[1].trim_end_matches('=')) else {
        return false;
    };
    matches!(serde_json::from_slice::<serde_json::Value>(&h), Ok(serde_json::Value::Object(_)))
        && matches!(serde_json::from_slice::<serde_json::Value>(&p), Ok(serde_json::Value::Object(_)))
}

const COMMON_WORDS: &[&str] = &[
    "the", "and", "you", "that", "this", "with", "for", "are", "not", "have", "your", "was", "from",
    "secret", "password", "flag", "key", "admin", "user", "hello", "is", "of", "to", "in", "it",
];

fn english_score(text: &str) -> usize {
    text.split(|c: char| !c.is_ascii_alphabetic())
        .filter(|w| COMMON_WORDS.contains(&w.to_ascii_lowercase().as_str()))
        .count()
}

/// Positive evidence for ROT13: at least two common English words appear after rotation and
/// the rotated text has at least three times the input's count. Ordinary English, identifiers
/// and encodings fail this.
fn rot13_reads_better(text: &str) -> bool {
    if text.len() > 64 * 1024 || text.bytes().filter(u8::is_ascii_alphabetic).count() < 6 {
        return false;
    }
    let rotated = String::from_utf8(crate::codec_ext::rot13(text.as_bytes())).unwrap_or_default();
    let after = english_score(&rotated);
    after >= 2 && after >= 3 * english_score(text).max(1)
}

fn detect_next_layer(
    input: &[u8],
    max_bytes: usize,
) -> Option<(&'static str, CodecOp, Option<CodecOp>, Result<Vec<u8>, CodecError>)> {
    if input.is_empty() {
        return None;
    }
    // 1. Gzip magic header
    if input.len() >= 3 && input[0] == 0x1f && input[1] == 0x8b && input[2] == 0x08 {
        return Some((
            "gzip",
            CodecOp::GzipDecompress,
            Some(CodecOp::GzipCompress),
            apply_single_bounded(input, &CodecOp::GzipDecompress, max_bytes),
        ));
    }
    // 2. JWT token (read-only inspection layer; signature isn't auto-re-signed)
    if looks_like_jwt(input) {
        return Some((
            "jwt",
            CodecOp::JwtDecode,
            None,
            apply_single_bounded(input, &CodecOp::JwtDecode, max_bytes),
        ));
    }
    // 3. Percent URL-encoding
    if has_valid_percent_escape(input) {
        if let Ok(decoded) = apply_single_bounded(input, &CodecOp::UrlDecode, max_bytes) {
            if decoded != input {
                return Some((
                    "url",
                    CodecOp::UrlDecode,
                    Some(CodecOp::UrlEncode),
                    Ok(decoded),
                ));
            }
        }
    }
    // 4. HTML entities
    if let Ok(s) = std::str::from_utf8(input) {
        if s.contains("&lt;")
            || s.contains("&gt;")
            || s.contains("&quot;")
            || s.contains("&#x27;")
            || s.contains("&#39;")
            || s.contains("&amp;")
        {
            if let Ok(decoded) = apply_single_bounded(input, &CodecOp::HtmlDecode, max_bytes) {
                if decoded != input {
                    return Some((
                        "html",
                        CodecOp::HtmlDecode,
                        Some(CodecOp::HtmlEncode),
                        Ok(decoded),
                    ));
                }
            }
        }
        // 5. Unicode escapes (\uXXXX)
        if s.contains("\\u") {
            if let Ok(decoded) = apply_single_bounded(input, &CodecOp::UnicodeUnescape, max_bytes) {
                if decoded != input {
                    return Some((
                        "unicode_escape",
                        CodecOp::UnicodeUnescape,
                        Some(CodecOp::UnicodeEscape),
                        Ok(decoded),
                    ));
                }
            }
        }
        let trimmed = s.trim();
        // 6. Hex encoding (even length >= 8, all hex digits, decodes to printable UTF-8 or gzip)
        if trimmed.len() >= 8
            && trimmed.len() % 2 == 0
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            if let Ok(decoded) = hex::decode(trimmed) {
                if looks_like_printable_utf8_or_magic(&decoded) {
                    return Some((
                        "hex",
                        CodecOp::HexDecode,
                        Some(CodecOp::HexEncode),
                        Ok(decoded),
                    ));
                }
            }
        }
        // 7a. Base32 (RFC 4648 upper-case alphabet, whole 8-symbol groups with padding)
        if trimmed.len() >= 8
            && trimmed.len() % 8 == 0
            && trimmed.bytes().all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b) || b == b'=')
            && trimmed.bytes().any(|b| (b'2'..=b'7').contains(&b) || b == b'=')
        {
            if let Ok(decoded) = crate::codec_ext::base32_decode(trimmed.as_bytes()) {
                if looks_like_printable_utf8_or_magic(&decoded) {
                    return Some(("base32", CodecOp::Base32Decode, Some(CodecOp::Base32Encode), Ok(decoded)));
                }
            }
        }
        // 7. Standard Base64
        if trimmed.len() >= 8
            && trimmed.len() % 4 == 0
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            if let Ok(decoded) = STANDARD.decode(trimmed) {
                if looks_like_printable_utf8_or_magic(&decoded) {
                    return Some((
                        "base64",
                        CodecOp::Base64Decode,
                        Some(CodecOp::Base64Encode),
                        Ok(decoded),
                    ));
                }
            }
        }
        // 8. URL-safe Base64 (no pad)
        if trimmed.len() >= 8
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
            && (trimmed.contains('-') || trimmed.contains('_') || trimmed.len() % 4 != 0)
        {
            if let Ok(decoded) = URL_SAFE_NO_PAD.decode(trimmed.trim_end_matches('=')) {
                if looks_like_printable_utf8_or_magic(&decoded) {
                    return Some((
                        "base64url",
                        CodecOp::Base64UrlDecode,
                        Some(CodecOp::Base64UrlEncode),
                        Ok(decoded),
                    ));
                }
            }
        }
        // 9. Z85: whole 5-character groups, at least one Z85 punctuation character, and the
        // result must be printable text or a known format (plain words decode to binary).
        if trimmed.len() >= 10
            && trimmed.len() % 5 == 0
            && trimmed.bytes().any(|b| b".-:+=^!/*?&<>()[]{}@%$#".contains(&b))
        {
            if let Ok(decoded) = crate::codec_ext::z85_decode(trimmed.as_bytes()) {
                if looks_like_printable_utf8_or_magic(&decoded) {
                    return Some(("z85", CodecOp::Z85Decode, Some(CodecOp::Z85Encode), Ok(decoded)));
                }
            }
        }
        // 10. ROT13: only when the rotated text reads as English and the input clearly does not.
        if rot13_reads_better(s) {
            return Some(("rot13", CodecOp::Rot13, Some(CodecOp::Rot13), Ok(crate::codec_ext::rot13(input))));
        }
    }
    None
}

/// Automatically detect and recursively peel nested encoding/compression layers
/// (e.g., URL -> Base64 -> Gzip -> JSON) with strict depth and output byte limits.
/// Returns intermediate layers and reversible encode ops so callers can edit an
/// intermediate layer and re-encode back to wire format.
pub fn smart_decode(input: &[u8], max_depth: usize, max_bytes: usize) -> SmartDecodeResult {
    let max_depth = max_depth.clamp(1, 12);
    let mut current = input.to_vec();
    let mut layers = Vec::new();
    let mut reverse_ops = Vec::new();
    let mut stopped_reason = None;

    for depth in 1..=max_depth {
        let Some((name, decode_op, encode_op, result)) = detect_next_layer(&current, max_bytes) else {
            break;
        };
        match result {
            Ok(next) => {
                if next == current {
                    break;
                }
                let is_valid_utf8 = std::str::from_utf8(&next).is_ok();
                if let Some(ref rev) = encode_op {
                    reverse_ops.push(rev.clone());
                }
                layers.push(SmartDecodeLayer {
                    depth,
                    detected_encoding: name.to_string(),
                    decode_op,
                    encode_op,
                    output_text: String::from_utf8_lossy(&next).to_string(),
                    output_base64: STANDARD.encode(&next),
                    byte_len: next.len(),
                    is_valid_utf8,
                });
                current = next;
                if name == "jwt" {
                    // JWT decode emits formatted JSON view; stop peeling further.
                    break;
                }
            }
            Err(err) => {
                stopped_reason = Some(format!("layer {depth} ({name}) failed: {err}"));
                break;
            }
        }
    }
    reverse_ops.reverse();

    SmartDecodeResult {
        original_base64: STANDARD.encode(input),
        layers,
        final_text: String::from_utf8_lossy(&current).to_string(),
        final_base64: STANDARD.encode(&current),
        reverse_ops,
        stopped_reason,
    }
}

/// Re-encode edited bytes through an ordered sequence of encode operations
/// (for example `SmartDecodeResult::reverse_ops`).
pub fn reencode_layers(
    edited: &[u8],
    encode_ops: &[CodecOp],
    max_bytes: usize,
) -> Result<Vec<u8>, CodecError> {
    let mut current = edited.to_vec();
    for op in encode_ops {
        current = apply_single_bounded(&current, op, max_bytes)?;
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_codecs_work_in_pipelines_and_parameters_stay_private() {
        let op: CodecOp = serde_json::from_str(r#"{"aes_cbc_decrypt":{"key_hex":"000102030405060708090a0b0c0d0e0f","iv_hex":"0f0e0d0c0b0a09080706050403020100"}}"#).unwrap();
        let cipher = hex::decode("400a07a976bd97776e4d3e6b1749dc50").unwrap();
        assert_eq!(apply_single(&cipher, &op).unwrap(), b"attack at dawn");
        let shown = serde_json::to_string(&op).unwrap();
        assert!(!shown.contains("0001020304"), "the key must not be serialized back: {shown}");
        let plain: CodecOp = serde_json::from_str("\"rot13\"").unwrap();
        assert_eq!(plain, CodecOp::Rot13);
        let steps = apply_pipeline(b"1,2,3", &[serde_json::from_str(r#"{"hashids_encode":{"salt":"this is my salt"}}"#).unwrap()]).unwrap();
        assert_eq!(steps[0].output_text, "laHquq");
        let back: CodecOp = serde_json::from_str(r#"{"hashids_decode":{"salt":"this is my salt"}}"#).unwrap();
        assert_eq!(apply_single(b"laHquq", &back).unwrap(), b"1,2,3");
        assert!(apply_single(b"laHquX", &back).is_err());
    }

    #[test]
    fn smart_decode_finds_rot13_base32_and_z85_only_on_evidence() {
        let inner = crate::codec_ext::rot13(b"the secret password is under the mat");
        let wrapped = STANDARD.encode(&inner);
        let res = smart_decode(wrapped.as_bytes(), 8, 1 << 20);
        let names: Vec<&str> = res.layers.iter().map(|l| l.detected_encoding.as_str()).collect();
        assert_eq!(names, ["base64", "rot13"], "{res:?}");
        assert_eq!(res.final_text, "the secret password is under the mat");
        assert_eq!(reencode_layers(res.final_text.as_bytes(), &res.reverse_ops, 1 << 20).unwrap(), wrapped.as_bytes());

        let b32 = crate::codec_ext::base32_encode(b"hello from base32");
        let res = smart_decode(&b32, 8, 1 << 20);
        assert_eq!(res.layers[0].detected_encoding, "base32");
        assert_eq!(res.final_text, "hello from base32");

        let z = crate::codec_ext::z85_encode(b"a z85 encoded sentence!!").unwrap();
        let res = smart_decode(&z, 8, 1 << 20);
        assert_eq!(res.layers.first().map(|l| l.detected_encoding.as_str()), Some("z85"), "{}", String::from_utf8_lossy(&z));

        for negative in [
            "The quick brown fox jumps over the lazy dog and you know that",
            "HelloWorld",
            "550e8400-e29b-41d4-a716-446655440000",
            "user_id=12345&session=abcdef",
            "deadbeefcafebabe",
        ] {
            let res = smart_decode(negative.as_bytes(), 8, 1 << 20);
            assert!(res.layers.is_empty(), "{negative}: {:?}", res.layers);
        }
        let binary_b64 = STANDARD.encode([0u8, 159, 146, 150, 255, 1, 2, 3, 200, 201]);
        assert!(smart_decode(binary_b64.as_bytes(), 8, 1 << 20).layers.iter().all(|l| l.detected_encoding != "rot13"));
    }

    #[test]
    fn roundtrips_all_codecs_and_jwt() {
        let sample = b"<script>alert('a&b=100%')</script>\x00\xff";
        for (enc, dec) in [
            (CodecOp::UrlEncode, CodecOp::UrlDecode),
            (CodecOp::Base64Encode, CodecOp::Base64Decode),
            (CodecOp::Base64UrlEncode, CodecOp::Base64UrlDecode),
            (CodecOp::HexEncode, CodecOp::HexDecode),
            (CodecOp::GzipCompress, CodecOp::GzipDecompress),
            (CodecOp::DeflateCompress, CodecOp::DeflateDecompress),
        ] {
            let e = apply_single(sample, &enc).unwrap();
            let d = apply_single(&e, &dec).unwrap();
            assert_eq!(d, sample, "roundtrip failed for {enc:?}");
        }

        let html_in = b"<div title=\"a'b\">&</div>";
        let html_enc = apply_single(html_in, &CodecOp::HtmlEncode).unwrap();
        assert_eq!(apply_single(&html_enc, &CodecOp::HtmlDecode).unwrap(), html_in);

        let uni_in = "hi🦀".as_bytes();
        let uni_enc = apply_single(uni_in, &CodecOp::UnicodeEscape).unwrap();
        assert_eq!(apply_single(&uni_enc, &CodecOp::UnicodeUnescape).unwrap(), uni_in);

        let jwt = b"eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.";
        let decoded = String::from_utf8(apply_single(jwt, &CodecOp::JwtDecode).unwrap()).unwrap();
        assert!(decoded.contains("\"alg\": \"none\""));
        assert!(decoded.contains("\"sub\": \"admin\""));

        let sha = String::from_utf8(apply_single(b"spidertron", &CodecOp::Sha256).unwrap()).unwrap();
        assert_eq!(sha.len(), 64);

        let dump = format_hexdump(b"GET / HTTP/1.1\r\n");
        assert!(dump.contains("00000000"));
        assert!(dump.contains("|GET / HTTP/1.1..|"));
    }

    #[test]
    fn bounded_gzip_rejects_oversized_expansion() {
        let large = vec![b'A'; 64 * 1024];
        let gz = apply_single(&large, &CodecOp::GzipCompress).unwrap();
        assert!(gz.len() < 1024);
        let err = apply_single_bounded(&gz, &CodecOp::GzipDecompress, 2048).unwrap_err();
        assert!(matches!(err, CodecError::OutputLimitExceeded { limit: 2048 }));
    }

    #[test]
    fn smart_decode_peels_nested_layers_and_reencodes_edits() {
        // Inner JSON -> Gzip -> Base64 -> URL-encoded
        let original = br#"{"role":"user","id":42}"#;
        let gz = apply_single(original, &CodecOp::GzipCompress).unwrap();
        let b64 = apply_single(&gz, &CodecOp::Base64Encode).unwrap();
        let url = apply_single(&b64, &CodecOp::UrlEncode).unwrap();

        let res = smart_decode(&url, 8, DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES);
        assert_eq!(res.layers.len(), 3);
        assert_eq!(res.layers[0].detected_encoding, "url");
        assert_eq!(res.layers[1].detected_encoding, "base64");
        assert_eq!(res.layers[2].detected_encoding, "gzip");
        assert_eq!(res.final_text, r#"{"role":"user","id":42}"#);
        assert_eq!(
            res.reverse_ops,
            vec![
                CodecOp::GzipCompress,
                CodecOp::Base64Encode,
                CodecOp::UrlEncode
            ]
        );

        // Edit the decoded JSON and re-encode through the exact inverse chain
        let edited = br#"{"role":"admin","id":42}"#;
        let reencoded =
            reencode_layers(edited, &res.reverse_ops, DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES)
                .unwrap();
        let roundtrip = smart_decode(&reencoded, 8, DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES);
        assert_eq!(roundtrip.final_text, r#"{"role":"admin","id":42}"#);
    }

    #[test]
    fn smart_decode_bounds_malicious_nested_gzip_safely() {
        let bomb = vec![b'Z'; 100_000];
        let gz = apply_single(&bomb, &CodecOp::GzipCompress).unwrap();
        let b64 = apply_single(&gz, &CodecOp::Base64Encode).unwrap();
        let res = smart_decode(&b64, 6, 4096);
        assert_eq!(res.layers.len(), 1);
        assert_eq!(res.layers[0].detected_encoding, "base64");
        assert!(
            res.stopped_reason
                .as_deref()
                .unwrap_or("")
                .contains("exceeded configured limit"),
            "expected explicit size limit error, got {:?}",
            res.stopped_reason
        );
    }
}
