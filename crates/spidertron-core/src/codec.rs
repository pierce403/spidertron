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

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("decode failed: {0}")]
    Decode(String),
    #[error("invalid UTF-8: {0}")]
    Utf8(String),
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodecStepResult {
    pub op: CodecOp,
    pub output_text: String,
    pub output_base64: String,
    pub byte_len: usize,
}

pub fn apply_pipeline(input: &[u8], ops: &[CodecOp]) -> Result<Vec<CodecStepResult>, CodecError> {
    let mut current = input.to_vec();
    let mut steps = Vec::with_capacity(ops.len());
    for op in ops {
        current = apply_single(&current, op)?;
        steps.push(CodecStepResult {
            op: op.clone(),
            output_text: String::from_utf8_lossy(&current).to_string(),
            output_base64: STANDARD.encode(&current),
            byte_len: current.len(),
        });
    }
    Ok(steps)
}

pub fn apply_single(input: &[u8], op: &CodecOp) -> Result<Vec<u8>, CodecError> {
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
            let mut dec = GzDecoder::new(input);
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .map_err(|e| CodecError::Decode(e.to_string()))?;
            Ok(out)
        }
        CodecOp::DeflateCompress => {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(input)
                .map_err(|e| CodecError::Decode(e.to_string()))?;
            enc.finish().map_err(|e| CodecError::Decode(e.to_string()))
        }
        CodecOp::DeflateDecompress => {
            let mut dec = DeflateDecoder::new(input);
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .map_err(|e| CodecError::Decode(e.to_string()))?;
            Ok(out)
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
