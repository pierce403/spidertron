use crate::codec::{
    apply_single_bounded, reencode_layers, CodecOp, DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES,
};
use crate::http::{
    inspected_body_view_bounded, DecodedBodyView, find_header_end, has_chunked_encoding, header_value,
    parse_raw_request, parse_raw_response, recalculate_content_length_with_trace, RawHeader,
    DEFAULT_MAX_DECODED_BYTES,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum InspectorError {
    #[error("span [{start}..{end}] is out of bounds for {len}-byte message")]
    InvalidSpan { start: usize, end: usize, len: usize },
    #[error("invalid base64 replacement: {0}")]
    InvalidBase64(String),
    #[error("re-encoding failed: {0}")]
    EncodeFailed(String),
    #[error("unsupported edit: {0}")]
    UnsupportedEdit(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ByteSpan {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FieldSection {
    Header,
    QueryParam,
    Cookie,
    FormParam,
    JsonField,
    GraphqlField,
    XmlElement,
    MultipartPart,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectedField {
    pub id: String,
    pub section: FieldSection,
    pub name: String,
    pub raw_value: String,
    pub raw_value_base64: String,
    pub decoded_value: String,
    pub encoding: Option<String>,
    pub span: Option<ByteSpan>,
    pub editable: bool,
    pub edit_note: Option<String>,
    pub is_binary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectedMessage {
    pub kind: String,
    pub byte_len: usize,
    pub has_binary_bytes: bool,
    pub line_ending: String,
    pub header_end: Option<usize>,
    pub body_offset: Option<usize>,
    pub content_type: String,
    pub content_encoding: String,
    pub transfer_encoding: String,
    pub charset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html_text_encoding: Option<String>,
    pub is_graphql: bool,
    pub renderable_html: bool,
    pub headers: Vec<InspectedField>,
    pub query_params: Vec<InspectedField>,
    pub cookies: Vec<InspectedField>,
    pub form_params: Vec<InspectedField>,
    pub json_fields: Vec<InspectedField>,
    pub xml_fields: Vec<InspectedField>,
    pub multipart_parts: Vec<InspectedField>,
    pub decoded_body_text: String,
    pub decoded_body_base64: String,
    pub decoded_body_byte_len: usize,
    pub decoded_body_truncated: bool,
    #[serde(default)]
    pub decoded_body_failed: bool,
    pub decoded_body_error: Option<String>,
    pub decoded_body_pretty: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum NewlineMode {
    #[default]
    Preserve,
    Crlf,
    Lf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpanEditRequest {
    pub span: ByteSpan,
    #[serde(default)]
    pub replacement_text: Option<String>,
    #[serde(default)]
    pub replacement_base64: Option<String>,
    #[serde(default)]
    pub reencode_ops: Vec<CodecOp>,
    #[serde(default)]
    pub json_escape_string: bool,
    #[serde(default = "default_true")]
    pub auto_content_length: bool,
    #[serde(default)]
    pub newline_mode: NewlineMode,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpanEditResult {
    pub raw_bytes: Vec<u8>,
    pub raw_base64: String,
    pub raw_text: String,
    pub edited_span: ByteSpan,
    pub transforms: Vec<String>,
}

fn contains_binary_or_non_utf8(bytes: &[u8]) -> bool {
    bytes.contains(&0) || std::str::from_utf8(bytes).is_err()
}

fn detect_line_ending(header_bytes: &[u8]) -> &'static str {
    let mut crlf = 0usize;
    let mut lf = 0usize;
    for (i, &b) in header_bytes.iter().enumerate() {
        if b == b'\n' {
            if i > 0 && header_bytes[i - 1] == b'\r' {
                crlf += 1;
            } else {
                lf += 1;
            }
        }
    }
    match (crlf > 0, lf > 0) {
        (true, false) => "crlf",
        (false, true) => "lf",
        (true, true) => "mixed",
        (false, false) => "none",
    }
}

pub fn declared_charset(content_type: &str) -> Option<String> {
    let media = content_type.parse::<mime::Mime>().ok()?;
    media.get_param(mime::CHARSET).map(|value| value.as_str().to_owned())
}

/// Interpret text in a saved HTML body. The BOM takes precedence over the HTTP
/// charset. Unlabelled content keeps the inspector's UTF-8 fallback.
pub fn decode_html_text<'a>(body: &'a [u8], charset: Option<&str>) -> (std::borrow::Cow<'a, str>, &'static str) {
    let encoding = charset.and_then(|label| encoding_rs::Encoding::for_label(label.as_bytes()))
        .unwrap_or(encoding_rs::UTF_8);
    let (text, actual_encoding, _) = encoding.decode(body);
    (text, actual_encoding.name())
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    if !content_type.to_ascii_lowercase().contains("multipart/") {
        return None;
    }
    for part in content_type.split(';').skip(1) {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("boundary") {
                let cleaned = v.trim().trim_matches('"').trim_matches('\'');
                if !cleaned.is_empty() {
                    return Some(cleaned.to_string());
                }
            }
        }
    }
    None
}

fn url_decode_lossy(raw: &[u8]) -> String {
    match apply_single_bounded(raw, &CodecOp::UrlDecode, DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES) {
        Ok(b) => String::from_utf8_lossy(&b).to_string(),
        Err(_) => String::from_utf8_lossy(raw).to_string(),
    }
}

/// Inspect an arbitrary raw HTTP request or response byte slice without mutating
/// or normalizing the original bytes. Every editable structured field carries its
/// exact `ByteSpan` into `raw`.
pub fn inspect_http_message(raw: &[u8], max_decoded_bytes: usize) -> InspectedMessage {
    let max_decoded_bytes = if max_decoded_bytes == 0 {
        DEFAULT_MAX_DECODED_BYTES
    } else {
        max_decoded_bytes
    };

    let has_binary_bytes = contains_binary_or_non_utf8(raw);
    let mut warnings = Vec::new();
    if has_binary_bytes {
        warnings.push(
            "Message contains NUL or non-UTF-8 bytes; use Hex mode or span-safe field edits to preserve untouched bytes."
                .to_string(),
        );
    }

    let Some((hdr_end, body_offset, _)) = find_header_end(raw) else {
        warnings.push("Incomplete or non-HTTP message: header terminator not found.".to_string());
        return InspectedMessage {
            kind: "unknown".to_string(),
            byte_len: raw.len(),
            has_binary_bytes,
            line_ending: detect_line_ending(raw).to_string(),
            header_end: None,
            body_offset: None,
            content_type: String::new(),
            content_encoding: String::new(),
            transfer_encoding: String::new(),
            charset: None,
            html_text_encoding: None,
            is_graphql: false,
            renderable_html: false,
            headers: Vec::new(),
            query_params: Vec::new(),
            cookies: Vec::new(),
            form_params: Vec::new(),
            json_fields: Vec::new(),
            xml_fields: Vec::new(),
            multipart_parts: Vec::new(),
            decoded_body_text: String::from_utf8_lossy(raw).to_string(),
            decoded_body_base64: STANDARD.encode(raw),
            decoded_body_byte_len: raw.len(),
            decoded_body_truncated: false,
            decoded_body_failed: true,
            decoded_body_error: None,
            decoded_body_pretty: None,
            warnings,
        };
    };

    let line_ending = detect_line_ending(&raw[..hdr_end]).to_string();
    let (kind, parsed_headers): (&str, Vec<RawHeader>) =
        if let Ok(resp) = parse_raw_response(raw) {
            ("response", resp.headers)
        } else if let Ok(req) = parse_raw_request(raw) {
            ("request", req.headers)
        } else {
            warnings.push("Unrecognized HTTP start line; header spans still extracted.".to_string());
            ("unknown", Vec::new())
        };

    let content_type = header_value(&parsed_headers, "content-type")
        .unwrap_or("")
        .to_string();
    let content_encoding = header_value(&parsed_headers, "content-encoding")
        .unwrap_or("")
        .to_string();
    let transfer_encoding = header_value(&parsed_headers, "transfer-encoding")
        .unwrap_or("")
        .to_string();
    let charset = declared_charset(&content_type);
    if let Some(ref cs) = charset {
        if !cs.eq_ignore_ascii_case("utf-8")
            && !cs.eq_ignore_ascii_case("utf8")
            && !cs.eq_ignore_ascii_case("us-ascii")
            && !cs.eq_ignore_ascii_case("ascii")
        {
            warnings.push(format!(
                "Non-UTF-8 charset declared ({cs}); raw bytes are preserved unchanged."
            ));
        }
    }

    // Walk header lines with exact byte offsets into `raw[..hdr_end]`.
    let mut headers = Vec::new();
    let mut query_params = Vec::new();
    let mut cookies = Vec::new();

    let mut pos = 0usize;
    let mut line_idx = 0usize;
    while pos <= hdr_end {
        let line_start = pos;
        let mut line_end = line_start;
        while line_end < hdr_end && raw[line_end] != b'\n' {
            line_end += 1;
        }
        let content_end = if line_end > line_start && raw[line_end - 1] == b'\r' {
            line_end - 1
        } else {
            line_end
        };
        let line = &raw[line_start..content_end];

        if line_idx == 0 && kind == "request" {
            // Extract query parameter spans directly from start line target.
            extract_query_param_spans(line, line_start, &mut query_params);
        } else if line_idx > 0 && !line.is_empty() {
            if let Some(colon) = line.iter().position(|&b| b == b':') {
                let name_bytes = &line[..colon];
                let mut val_rel = colon + 1;
                while val_rel < line.len() && matches!(line[val_rel], b' ' | b'\t') {
                    val_rel += 1;
                }
                let val_start = line_start + val_rel;
                let val_end = content_end;
                let val_bytes = &raw[val_start..val_end];
                let name_str = String::from_utf8_lossy(name_bytes).to_string();
                let val_str = String::from_utf8_lossy(val_bytes).to_string();
                let is_bin = contains_binary_or_non_utf8(val_bytes);
                let field_id = format!("hdr:{}", headers.len());
                headers.push(InspectedField {
                    id: field_id,
                    section: FieldSection::Header,
                    name: name_str.clone(),
                    raw_value: val_str.clone(),
                    raw_value_base64: STANDARD.encode(val_bytes),
                    decoded_value: val_str,
                    encoding: None,
                    span: Some(ByteSpan {
                        start: val_start,
                        end: val_end,
                    }),
                    editable: true,
                    edit_note: None,
                    is_binary: is_bin,
                });

                if name_str.eq_ignore_ascii_case("cookie") {
                    extract_request_cookie_spans(raw, val_start, val_end, &mut cookies);
                } else if name_str.eq_ignore_ascii_case("set-cookie") {
                    extract_set_cookie_span(raw, val_start, val_end, &mut cookies);
                }
            }
        }

        line_idx += 1;
        if line_end >= hdr_end {
            break;
        }
        pos = line_end + 1;
    }

    // Decode body (bounded!) while preserving original raw bytes intact.
    let raw_body = &raw[body_offset..];
    let decoded_view = inspected_body_view_bounded(raw, &parsed_headers, body_offset, max_decoded_bytes)
        .unwrap_or_else(|field| DecodedBodyView {
            bytes: raw_body[..raw_body.len().min(max_decoded_bytes)].to_vec(),
            truncated: raw_body.len() > max_decoded_bytes,
            decoding_failed: true,
            error: Some(format!("Unsupported {field} in saved message")),
        });
    if decoded_view.truncated {
        warnings.push(format!(
            "Decoded body exceeded {max_decoded_bytes}-byte view limit and was truncated for display; original wire bytes are intact."
        ));
    }
    if let Some(ref derr) = decoded_view.error {
        warnings.push(format!("Body decode warning: {derr}"));
    }

    let is_compressed_or_chunked = has_chunked_encoding(&parsed_headers)
        || !content_encoding.trim().is_empty() && !content_encoding.eq_ignore_ascii_case("identity");
    let direct_body_offset = if is_compressed_or_chunked {
        None
    } else {
        Some(body_offset)
    };
    let body_for_parse: &[u8] = if decoded_view.decoding_failed {
        &[]
    } else if is_compressed_or_chunked {
        &decoded_view.bytes
    } else {
        raw_body
    };

    let mut form_params = Vec::new();
    let mut json_fields = Vec::new();
    let mut xml_fields = Vec::new();
    let mut multipart_parts = Vec::new();
    let mut is_graphql = false;
    let mut decoded_body_pretty = None;

    let ct_lower = content_type.to_ascii_lowercase();
    if ct_lower.contains("application/x-www-form-urlencoded") {
        extract_form_param_spans(body_for_parse, direct_body_offset, &mut form_params);
    }

    // JSON / GraphQL parsing
    let trimmed_body = trim_ascii_whitespace(body_for_parse);
    if ct_lower.contains("json")
        || ct_lower.contains("graphql")
        || matches!(trimmed_body.first(), Some(b'{') | Some(b'['))
    {
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body_for_parse) {
            if let Ok(pretty) = serde_json::to_string_pretty(&val) {
                decoded_body_pretty = Some(pretty);
            }
            if let Some(obj) = val.as_object() {
                if obj.contains_key("query")
                    && (obj.contains_key("variables")
                        || obj.contains_key("operationName")
                        || ct_lower.contains("graphql"))
                {
                    is_graphql = true;
                }
            }
            extract_json_field_spans(body_for_parse, direct_body_offset, is_graphql, &mut json_fields);
        } else if ct_lower.contains("json") && !body_for_parse.is_empty() {
            warnings.push("Content-Type indicates JSON but body failed to parse as valid JSON.".to_string());
        }
    }

    // XML / SOAP leaf elements
    if ct_lower.contains("xml") || ct_lower.contains("soap") {
        extract_xml_leaf_spans(body_for_parse, direct_body_offset, &mut xml_fields);
    }

    // Multipart form-data parts
    if let Some(boundary) = extract_multipart_boundary(&content_type) {
        extract_multipart_spans(
            body_for_parse,
            direct_body_offset,
            &boundary,
            &mut multipart_parts,
        );
    }

    let media_type = content_type.split(';').next().unwrap_or("").trim();
    let renderable_html = !decoded_view.decoding_failed
        && (media_type.eq_ignore_ascii_case("text/html")
            || media_type.eq_ignore_ascii_case("application/xhtml+xml"));

    let (decoded_body_text, html_text_encoding) = if renderable_html {
        let (text, encoding) = decode_html_text(&decoded_view.bytes, charset.as_deref());
        (text.into_owned(), Some(encoding.to_owned()))
    } else {
        (String::from_utf8_lossy(&decoded_view.bytes).into_owned(), None)
    };

    InspectedMessage {
        kind: kind.to_string(),
        byte_len: raw.len(),
        has_binary_bytes,
        line_ending,
        header_end: Some(hdr_end),
        body_offset: Some(body_offset),
        content_type,
        content_encoding,
        transfer_encoding,
        charset,
        html_text_encoding,
        is_graphql,
        renderable_html,
        headers,
        query_params,
        cookies,
        form_params,
        json_fields,
        xml_fields,
        multipart_parts,
        decoded_body_text,
        decoded_body_base64: STANDARD.encode(&decoded_view.bytes),
        decoded_body_byte_len: decoded_view.bytes.len(),
        decoded_body_truncated: decoded_view.truncated,
        decoded_body_failed: decoded_view.decoding_failed,
        decoded_body_error: decoded_view.error,
        decoded_body_pretty,
        warnings,
    }
}

fn trim_ascii_whitespace(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn extract_query_param_spans(first_line: &[u8], line_offset: usize, out: &mut Vec<InspectedField>) {
    let Some(sp1) = first_line.iter().position(|&b| b == b' ') else {
        return;
    };
    let after_sp1 = &first_line[sp1 + 1..];
    let target_len = after_sp1
        .iter()
        .position(|&b| b == b' ')
        .unwrap_or(after_sp1.len());
    let target = &after_sp1[..target_len];
    let target_offset = line_offset + sp1 + 1;
    let Some(q_idx) = target.iter().position(|&b| b == b'?') else {
        return;
    };
    let query = &target[q_idx + 1..];
    let query_offset = target_offset + q_idx + 1;
    let mut rel = 0usize;
    while rel <= query.len() {
        let pair_start = rel;
        let pair_end = query[rel..]
            .iter()
            .position(|&b| b == b'&')
            .map(|p| rel + p)
            .unwrap_or(query.len());
        let pair = &query[pair_start..pair_end];
        if !pair.is_empty() {
            let (name_b, val_start, val_end) = match pair.iter().position(|&b| b == b'=') {
                Some(eq) => (
                    &pair[..eq],
                    query_offset + pair_start + eq + 1,
                    query_offset + pair_end,
                ),
                None => (pair, query_offset + pair_end, query_offset + pair_end),
            };
            let val_b = &query[(val_start - query_offset)..(val_end - query_offset)];
            let id = format!("query:{}", out.len());
            out.push(InspectedField {
                id,
                section: FieldSection::QueryParam,
                name: url_decode_lossy(name_b),
                raw_value: String::from_utf8_lossy(val_b).to_string(),
                raw_value_base64: STANDARD.encode(val_b),
                decoded_value: url_decode_lossy(val_b),
                encoding: Some("url".to_string()),
                span: Some(ByteSpan {
                    start: val_start,
                    end: val_end,
                }),
                editable: true,
                edit_note: None,
                is_binary: contains_binary_or_non_utf8(val_b),
            });
        }
        if pair_end >= query.len() {
            break;
        }
        rel = pair_end + 1;
    }
}

fn extract_request_cookie_spans(
    raw: &[u8],
    val_start: usize,
    val_end: usize,
    out: &mut Vec<InspectedField>,
) {
    let slice = &raw[val_start..val_end];
    let mut rel = 0usize;
    while rel <= slice.len() {
        let seg_start = rel;
        let seg_end = slice[rel..]
            .iter()
            .position(|&b| b == b';')
            .map(|p| rel + p)
            .unwrap_or(slice.len());
        let mut s = seg_start;
        while s < seg_end && matches!(slice[s], b' ' | b'\t') {
            s += 1;
        }
        let mut e = seg_end;
        while e > s && matches!(slice[e - 1], b' ' | b'\t') {
            e -= 1;
        }
        if e > s {
            let pair = &slice[s..e];
            if let Some(eq) = pair.iter().position(|&b| b == b'=') {
                let name = String::from_utf8_lossy(&pair[..eq]).trim().to_string();
                let v_abs_start = val_start + s + eq + 1;
                let v_abs_end = val_start + e;
                let val_b = &raw[v_abs_start..v_abs_end];
                out.push(InspectedField {
                    id: format!("cookie:{}", out.len()),
                    section: FieldSection::Cookie,
                    name,
                    raw_value: String::from_utf8_lossy(val_b).to_string(),
                    raw_value_base64: STANDARD.encode(val_b),
                    decoded_value: url_decode_lossy(val_b),
                    encoding: None,
                    span: Some(ByteSpan {
                        start: v_abs_start,
                        end: v_abs_end,
                    }),
                    editable: true,
                    edit_note: None,
                    is_binary: contains_binary_or_non_utf8(val_b),
                });
            }
        }
        if seg_end >= slice.len() {
            break;
        }
        rel = seg_end + 1;
    }
}

fn extract_set_cookie_span(
    raw: &[u8],
    val_start: usize,
    val_end: usize,
    out: &mut Vec<InspectedField>,
) {
    let slice = &raw[val_start..val_end];
    let first_semi = slice
        .iter()
        .position(|&b| b == b';')
        .unwrap_or(slice.len());
    let pair = &slice[..first_semi];
    if let Some(eq) = pair.iter().position(|&b| b == b'=') {
        let name = String::from_utf8_lossy(&pair[..eq]).trim().to_string();
        let v_abs_start = val_start + eq + 1;
        let v_abs_end = val_start + first_semi;
        let val_b = &raw[v_abs_start..v_abs_end];
        out.push(InspectedField {
            id: format!("setcookie:{}", out.len()),
            section: FieldSection::Cookie,
            name,
            raw_value: String::from_utf8_lossy(val_b).to_string(),
            raw_value_base64: STANDARD.encode(val_b),
            decoded_value: url_decode_lossy(val_b),
            encoding: None,
            span: Some(ByteSpan {
                start: v_abs_start,
                end: v_abs_end,
            }),
            editable: true,
            edit_note: None,
            is_binary: contains_binary_or_non_utf8(val_b),
        });
    }
}

fn extract_form_param_spans(
    body: &[u8],
    base_offset: Option<usize>,
    out: &mut Vec<InspectedField>,
) {
    let mut rel = 0usize;
    while rel <= body.len() {
        let pair_start = rel;
        let pair_end = body[rel..]
            .iter()
            .position(|&b| b == b'&')
            .map(|p| rel + p)
            .unwrap_or(body.len());
        let pair = &body[pair_start..pair_end];
        if !pair.is_empty() {
            let (name_b, val_rel_start, val_rel_end) = match pair.iter().position(|&b| b == b'=') {
                Some(eq) => (&pair[..eq], pair_start + eq + 1, pair_end),
                None => (pair, pair_end, pair_end),
            };
            let val_b = &body[val_rel_start..val_rel_end];
            let span = base_offset.map(|off| ByteSpan {
                start: off + val_rel_start,
                end: off + val_rel_end,
            });
            out.push(InspectedField {
                id: format!("form:{}", out.len()),
                section: FieldSection::FormParam,
                name: url_decode_lossy(name_b),
                raw_value: String::from_utf8_lossy(val_b).to_string(),
                raw_value_base64: STANDARD.encode(val_b),
                decoded_value: url_decode_lossy(val_b),
                encoding: Some("url".to_string()),
                span,
                editable: span.is_some(),
                edit_note: if span.is_none() {
                    Some("Body is compressed or chunked; edit raw/hex or remove transfer/content encoding first.".to_string())
                } else {
                    None
                },
                is_binary: contains_binary_or_non_utf8(val_b),
            });
        }
        if pair_end >= body.len() {
            break;
        }
        rel = pair_end + 1;
    }
}

/// Lightweight byte-offset JSON leaf scanner: finds exact raw byte spans of every
/// string content (inside quotes) and primitive literal without reformatting the JSON.
struct JsonSpanScanner<'a> {
    src: &'a [u8],
    pos: usize,
    base_offset: Option<usize>,
    is_graphql: bool,
    out: Vec<InspectedField>,
}

impl<'a> JsonSpanScanner<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_string_inner_span(&mut self) -> Option<(usize, usize)> {
        self.skip_ws();
        if self.pos >= self.src.len() || self.src[self.pos] != b'"' {
            return None;
        }
        self.pos += 1;
        let inner_start = self.pos;
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b'\\' => {
                    self.pos = (self.pos + 2).min(self.src.len());
                }
                b'"' => {
                    let inner_end = self.pos;
                    self.pos += 1;
                    return Some((inner_start, inner_end));
                }
                _ => self.pos += 1,
            }
        }
        None
    }

    fn parse_value(&mut self, path: &str, depth: usize) {
        if depth > 32 || self.out.len() >= 512 {
            return;
        }
        self.skip_ws();
        let Some(&b) = self.src.get(self.pos) else {
            return;
        };
        match b {
            b'{' => {
                self.pos += 1;
                loop {
                    self.skip_ws();
                    if self.pos >= self.src.len() {
                        break;
                    }
                    if self.src[self.pos] == b'}' {
                        self.pos += 1;
                        break;
                    }
                    let Some((ks, ke)) = self.parse_string_inner_span() else {
                        break;
                    };
                    let key_json = format!("\"{}\"", String::from_utf8_lossy(&self.src[ks..ke]));
                    let key = serde_json::from_str::<String>(&key_json)
                        .unwrap_or_else(|_| String::from_utf8_lossy(&self.src[ks..ke]).to_string());
                    self.skip_ws();
                    if self.pos < self.src.len() && self.src[self.pos] == b':' {
                        self.pos += 1;
                    } else {
                        break;
                    }
                    let child_path = if path.is_empty() {
                        key
                    } else {
                        format!("{path}.{key}")
                    };
                    self.parse_value(&child_path, depth + 1);
                    self.skip_ws();
                    if self.pos < self.src.len() && self.src[self.pos] == b',' {
                        self.pos += 1;
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut idx = 0usize;
                loop {
                    self.skip_ws();
                    if self.pos >= self.src.len() {
                        break;
                    }
                    if self.src[self.pos] == b']' {
                        self.pos += 1;
                        break;
                    }
                    let child_path = format!("{path}[{idx}]");
                    self.parse_value(&child_path, depth + 1);
                    idx += 1;
                    self.skip_ws();
                    if self.pos < self.src.len() && self.src[self.pos] == b',' {
                        self.pos += 1;
                    }
                }
            }
            b'"' => {
                if let Some((vs, ve)) = self.parse_string_inner_span() {
                    let raw_slice = &self.src[vs..ve];
                    let quoted = format!("\"{}\"", String::from_utf8_lossy(raw_slice));
                    let decoded = serde_json::from_str::<String>(&quoted)
                        .unwrap_or_else(|_| String::from_utf8_lossy(raw_slice).to_string());
                    let span = self.base_offset.map(|off| ByteSpan {
                        start: off + vs,
                        end: off + ve,
                    });
                    let section = if self.is_graphql {
                        FieldSection::GraphqlField
                    } else {
                        FieldSection::JsonField
                    };
                    self.out.push(InspectedField {
                        id: format!("json:{}", self.out.len()),
                        section,
                        name: if path.is_empty() { "$".to_string() } else { path.to_string() },
                        raw_value: String::from_utf8_lossy(raw_slice).to_string(),
                        raw_value_base64: STANDARD.encode(raw_slice),
                        decoded_value: decoded,
                        encoding: Some("json_string".to_string()),
                        span,
                        editable: span.is_some(),
                        edit_note: if span.is_none() {
                            Some("Body is compressed or chunked; edit raw/hex instead.".to_string())
                        } else {
                            None
                        },
                        is_binary: contains_binary_or_non_utf8(raw_slice),
                    });
                }
            }
            _ => {
                let start = self.pos;
                while self.pos < self.src.len()
                    && !matches!(
                        self.src[self.pos],
                        b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'
                    )
                {
                    self.pos += 1;
                }
                let end = self.pos;
                if end > start {
                    let raw_slice = &self.src[start..end];
                    let span = self.base_offset.map(|off| ByteSpan {
                        start: off + start,
                        end: off + end,
                    });
                    let section = if self.is_graphql {
                        FieldSection::GraphqlField
                    } else {
                        FieldSection::JsonField
                    };
                    let val_s = String::from_utf8_lossy(raw_slice).to_string();
                    self.out.push(InspectedField {
                        id: format!("json:{}", self.out.len()),
                        section,
                        name: if path.is_empty() { "$".to_string() } else { path.to_string() },
                        raw_value: val_s.clone(),
                        raw_value_base64: STANDARD.encode(raw_slice),
                        decoded_value: val_s,
                        encoding: Some("json_literal".to_string()),
                        span,
                        editable: span.is_some(),
                        edit_note: if span.is_none() {
                            Some("Body is compressed or chunked; edit raw/hex instead.".to_string())
                        } else {
                            None
                        },
                        is_binary: false,
                    });
                }
            }
        }
    }
}

fn extract_json_field_spans(
    body: &[u8],
    base_offset: Option<usize>,
    is_graphql: bool,
    out: &mut Vec<InspectedField>,
) {
    let mut scanner = JsonSpanScanner {
        src: body,
        pos: 0,
        base_offset,
        is_graphql,
        out: Vec::new(),
    };
    scanner.parse_value("", 0);
    out.extend(scanner.out);
}

fn extract_xml_leaf_spans(
    body: &[u8],
    base_offset: Option<usize>,
    out: &mut Vec<InspectedField>,
) {
    let mut i = 0usize;
    while i < body.len() && out.len() < 256 {
        if body[i] == b'<' {
            let Some(gt_rel) = body[i..].iter().position(|&b| b == b'>') else {
                break;
            };
            let tag_inner = &body[i + 1..i + gt_rel];
            if tag_inner.is_empty()
                || tag_inner.starts_with(b"/")
                || tag_inner.starts_with(b"?")
                || tag_inner.starts_with(b"!")
                || tag_inner.ends_with(b"/")
            {
                i += gt_rel + 1;
                continue;
            }
            let tag_name_end = tag_inner
                .iter()
                .position(|&b| b.is_ascii_whitespace())
                .unwrap_or(tag_inner.len());
            let tag_name = String::from_utf8_lossy(&tag_inner[..tag_name_end]).to_string();
            let text_start = i + gt_rel + 1;
            let close_pat = format!("</{tag_name}>");
            if let Some(next_lt_rel) = body[text_start..].iter().position(|&b| b == b'<') {
                let text_end = text_start + next_lt_rel;
                if body[text_end..].starts_with(close_pat.as_bytes()) {
                    let text_bytes = &body[text_start..text_end];
                    let span = base_offset.map(|off| ByteSpan {
                        start: off + text_start,
                        end: off + text_end,
                    });
                    let decoded = apply_single_bounded(
                        text_bytes,
                        &CodecOp::HtmlDecode,
                        DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES,
                    )
                    .map(|b| String::from_utf8_lossy(&b).to_string())
                    .unwrap_or_else(|_| String::from_utf8_lossy(text_bytes).to_string());
                    out.push(InspectedField {
                        id: format!("xml:{}", out.len()),
                        section: FieldSection::XmlElement,
                        name: tag_name,
                        raw_value: String::from_utf8_lossy(text_bytes).to_string(),
                        raw_value_base64: STANDARD.encode(text_bytes),
                        decoded_value: decoded,
                        encoding: Some("html".to_string()),
                        span,
                        editable: span.is_some(),
                        edit_note: if span.is_none() {
                            Some("Body is compressed or chunked; edit raw/hex instead.".to_string())
                        } else {
                            None
                        },
                        is_binary: contains_binary_or_non_utf8(text_bytes),
                    });
                    i = text_end + close_pat.len();
                    continue;
                }
            }
            i = text_start;
        } else {
            i += 1;
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_multipart_spans(
    body: &[u8],
    base_offset: Option<usize>,
    boundary: &str,
    out: &mut Vec<InspectedField>,
) {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut cursor = 0usize;

    while let Some(pos) = find_bytes(&body[cursor..], delim_bytes) {
        let part_hdr_start = cursor + pos + delim_bytes.len();
        if part_hdr_start + 2 <= body.len() && &body[part_hdr_start..part_hdr_start + 2] == b"--" {
            break;
        }
        let mut p = part_hdr_start;
        if p + 2 <= body.len() && &body[p..p + 2] == b"\r\n" {
            p += 2;
        } else if p < body.len() && body[p] == b'\n' {
            p += 1;
        }

        let Some(next_delim_rel) = find_bytes(&body[p..], delim_bytes) else {
            break;
        };
        let mut part_end = p + next_delim_rel;
        if part_end >= p + 2 && &body[part_end - 2..part_end] == b"\r\n" {
            part_end -= 2;
        } else if part_end >= p + 1 && body[part_end - 1] == b'\n' {
            part_end -= 1;
        }

        let part_slice = &body[p..part_end];
        if let Some((ph_end, pb_rel, _)) = find_header_end(part_slice) {
            let ph_str = String::from_utf8_lossy(&part_slice[..ph_end]);
            let mut part_name = format!("part_{}", out.len());
            for line in ph_str.lines() {
                if line.to_ascii_lowercase().starts_with("content-disposition:") {
                    if let Some(n_idx) = line.find("name=\"") {
                        let rest = &line[n_idx + 6..];
                        if let Some(end_q) = rest.find('"') {
                            part_name = rest[..end_q].to_string();
                        }
                    }
                    if let Some(f_idx) = line.find("filename=\"") {
                        let rest = &line[f_idx + 10..];
                        if let Some(end_q) = rest.find('"') {
                            part_name = format!("{part_name} ({})", &rest[..end_q]);
                        }
                    }
                }
            }
            let val_rel_start = p + pb_rel;
            let val_rel_end = part_end;
            let val_bytes = &body[val_rel_start..val_rel_end];
            let span = base_offset.map(|off| ByteSpan {
                start: off + val_rel_start,
                end: off + val_rel_end,
            });
            out.push(InspectedField {
                id: format!("multipart:{}", out.len()),
                section: FieldSection::MultipartPart,
                name: part_name,
                raw_value: String::from_utf8_lossy(val_bytes).to_string(),
                raw_value_base64: STANDARD.encode(val_bytes),
                decoded_value: String::from_utf8_lossy(val_bytes).to_string(),
                encoding: None,
                span,
                editable: span.is_some(),
                edit_note: if span.is_none() {
                    Some("Body is compressed or chunked; edit raw/hex instead.".to_string())
                } else {
                    None
                },
                is_binary: contains_binary_or_non_utf8(val_bytes),
            });
        }
        cursor = p + next_delim_rel;
    }
}

fn json_escape_inner_string(s: &str) -> String {
    let serialized = serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""));
    serialized[1..serialized.len().saturating_sub(1)].to_string()
}

fn normalize_header_newlines(raw: &[u8], target_eol: &[u8]) -> (Vec<u8>, bool) {
    let Some((hdr_end, body_offset, _)) = find_header_end(raw) else {
        return (raw.to_vec(), false);
    };
    let mut out = Vec::with_capacity(raw.len() + 16);
    let mut i = 0usize;
    while i < hdr_end {
        if raw[i] == b'\r' && i + 1 < hdr_end && raw[i + 1] == b'\n' {
            out.extend_from_slice(target_eol);
            i += 2;
        } else if raw[i] == b'\n' {
            out.extend_from_slice(target_eol);
            i += 1;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out.extend_from_slice(target_eol);
    out.extend_from_slice(target_eol);
    out.extend_from_slice(&raw[body_offset..]);
    let changed = out != raw;
    (out, changed)
}

/// Apply a byte-exact edit to a single `ByteSpan` within `raw` without modifying
/// any byte outside `[span.start, span.end)` (except optional explicit
/// `Content-Length` update or explicit header newline conversion).
pub fn apply_span_edit(raw: &[u8], req: &SpanEditRequest) -> Result<SpanEditResult, InspectorError> {
    if req.span.start > req.span.end || req.span.end > raw.len() {
        return Err(InspectorError::InvalidSpan {
            start: req.span.start,
            end: req.span.end,
            len: raw.len(),
        });
    }

    let mut replacement = if let Some(ref b64) = req.replacement_base64 {
        STANDARD
            .decode(b64.trim())
            .map_err(|e| InspectorError::InvalidBase64(e.to_string()))?
    } else if let Some(ref txt) = req.replacement_text {
        if req.json_escape_string {
            json_escape_inner_string(txt).into_bytes()
        } else {
            txt.as_bytes().to_vec()
        }
    } else {
        return Err(InspectorError::UnsupportedEdit(
            "either replacement_text or replacement_base64 must be provided".to_string(),
        ));
    };

    let mut transforms = Vec::new();
    if !req.reencode_ops.is_empty() {
        replacement = reencode_layers(
            &replacement,
            &req.reencode_ops,
            DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES,
        )
        .map_err(|e| InspectorError::EncodeFailed(e.to_string()))?;
        transforms.push(format!("reencoded({} ops)", req.reencode_ops.len()));
    }

    let mut out = Vec::with_capacity(raw.len() - (req.span.end - req.span.start) + replacement.len());
    out.extend_from_slice(&raw[..req.span.start]);
    out.extend_from_slice(&replacement);
    out.extend_from_slice(&raw[req.span.end..]);
    let edited_span = ByteSpan {
        start: req.span.start,
        end: req.span.start + replacement.len(),
    };
    transforms.push(format!(
        "span_edit[{}..{}->{}..{}]",
        req.span.start, req.span.end, edited_span.start, edited_span.end
    ));

    match req.newline_mode {
        NewlineMode::Preserve => {}
        NewlineMode::Crlf => {
            let (norm, changed) = normalize_header_newlines(&out, b"\r\n");
            if changed {
                out = norm;
                transforms.push("normalize_header_newlines_crlf".to_string());
            }
        }
        NewlineMode::Lf => {
            let (norm, changed) = normalize_header_newlines(&out, b"\n");
            if changed {
                out = norm;
                transforms.push("normalize_header_newlines_lf".to_string());
            }
        }
    }

    if req.auto_content_length {
        let (cl_bytes, changed) = recalculate_content_length_with_trace(&out);
        if changed {
            out = cl_bytes;
            transforms.push("recalculate_content_length".to_string());
        }
    }

    let raw_base64 = STANDARD.encode(&out);
    let raw_text = String::from_utf8_lossy(&out).to_string();
    Ok(SpanEditResult {
        raw_bytes: out,
        raw_base64,
        raw_text,
        edited_span,
        transforms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_text_uses_declared_encoding_and_bom_without_changing_byte_coordinates() {
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; note=\"charset=utf-8\"; charset=\"UTF-16LE\"\r\n\r\n".to_vec();
        let mut bytes = vec![0xfe, 0xff];
        for unit in "<p>é水</p>".encode_utf16() {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
        raw.extend_from_slice(&bytes);
        let shown = inspect_http_message(&raw, 1024);
        assert!(shown.charset.unwrap().eq_ignore_ascii_case("UTF-16LE"));
        assert_eq!(shown.html_text_encoding.as_deref(), Some("UTF-16BE"));
        assert_eq!(shown.decoded_body_text, "<p>é水</p>");
        assert_eq!(shown.decoded_body_base64, STANDARD.encode(&bytes));
        assert_eq!(shown.decoded_body_byte_len, bytes.len());
        let truncated = inspect_http_message(&raw, 5);
        assert!(truncated.decoded_body_truncated);
        assert_eq!(truncated.decoded_body_byte_len, 5);
        assert_eq!(truncated.decoded_body_text, "<\u{fffd}");
        let unlabelled = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; note=\"x;charset=UTF-16BE\"\r\n\r\n<html>";
        assert_eq!(inspect_http_message(unlabelled, 1024).decoded_body_text, "<html>");
    }

    #[test]
    fn inspector_keeps_fallback_bytes_separate_from_decoded_structures() {
        let json = br#"{"item":7}"#;
        for coding in ["deflate", "br", "gzip, deflate"] {
            let mut raw = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: {coding}\r\n\r\n").into_bytes();
            raw.extend_from_slice(json);
            let view = inspect_http_message(&raw, 64);
            assert!(view.decoded_body_failed);
            assert!(view.decoded_body_error.is_some());
            assert_eq!(view.decoded_body_base64, STANDARD.encode(json));
            assert!(view.json_fields.is_empty());
            assert!(view.decoded_body_pretty.is_none());
        }
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>Hello</h1>";
        let prefix = inspect_http_message(raw, 4);
        assert!(prefix.decoded_body_truncated && prefix.renderable_html);
        assert!(!prefix.decoded_body_failed);
        let lookalike = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; note=text/html\r\n\r\n<h1>Hello</h1>";
        assert!(!inspect_http_message(lookalike, 64).renderable_html);
    }

    #[test]
    fn span_edit_preserves_untouched_binary_and_duplicate_headers_verbatim() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"POST /api/items?q=hello%20world&keep=1 HTTP/1.1\r\n");
        raw.extend_from_slice(b"Host: target.local\r\n");
        raw.extend_from_slice(b"X-Dup: first\r\n");
        raw.extend_from_slice(b"X-Dup: second\r\n");
        raw.extend_from_slice(b"X-Raw-Bin: ");
        raw.extend_from_slice(&[0xff, 0xfe, 0x00, 0x41]);
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(b"Cookie: sid=abc123; theme=dark\r\n");
        raw.extend_from_slice(b"Content-Type: application/json\r\n");
        let body = br#"{"user":{"role":"guest","id":7},"keep":"ok"}"#;
        raw.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        raw.extend_from_slice(body);

        let inspected = inspect_http_message(&raw, DEFAULT_MAX_DECODED_BYTES);
        assert_eq!(inspected.kind, "request");
        assert!(inspected.has_binary_bytes);
        assert_eq!(inspected.query_params.len(), 2);
        assert_eq!(inspected.query_params[0].decoded_value, "hello world");
        assert_eq!(inspected.cookies.len(), 2);
        assert_eq!(inspected.cookies[0].name, "sid");
        assert_eq!(inspected.cookies[0].raw_value, "abc123");

        let role_field = inspected
            .json_fields
            .iter()
            .find(|f| f.name == "user.role")
            .expect("user.role field");
        assert_eq!(role_field.decoded_value, "guest");
        let role_span = role_field.span.expect("span");

        // Edit ONLY user.role -> "administrator"
        let edited = apply_span_edit(
            &raw,
            &SpanEditRequest {
                span: role_span,
                replacement_text: Some("administrator".to_string()),
                replacement_base64: None,
                reencode_ops: Vec::new(),
                json_escape_string: true,
                auto_content_length: true,
                newline_mode: NewlineMode::Preserve,
            },
        )
        .unwrap();

        // Untouched raw binary header, duplicate headers, query string, cookies, and JSON formatting stay exact!
        assert!(edited
            .raw_bytes
            .windows(4)
            .any(|w| w == [0xff, 0xfe, 0x00, 0x41]));
        let text = String::from_utf8_lossy(&edited.raw_bytes);
        assert!(text.contains("X-Dup: first\r\nX-Dup: second\r\n"));
        assert!(text.contains(r#"{"user":{"role":"administrator","id":7},"keep":"ok"}"#));
        assert!(text.contains(&format!(
            "Content-Length: {}",
            r#"{"user":{"role":"administrator","id":7},"keep":"ok"}"#.len()
        )));
    }

    #[test]
    fn multipart_and_xml_and_compressed_readonly_fields_behave_safely() {
        let mut mp = Vec::new();
        mp.extend_from_slice(
            b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Type: multipart/form-data; boundary=BOUND\r\n\r\n",
        );
        mp.extend_from_slice(b"--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n\r\n");
        mp.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x00, 0xff]);
        mp.extend_from_slice(b"\r\n--BOUND\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n--BOUND--\r\n");

        let info = inspect_http_message(&mp, DEFAULT_MAX_DECODED_BYTES);
        assert_eq!(info.multipart_parts.len(), 2);
        assert!(info.multipart_parts[0].is_binary);
        assert_eq!(info.multipart_parts[1].name, "note");
        assert_eq!(info.multipart_parts[1].decoded_value, "hello");

        // Editing "note" leaves the binary PNG part completely untouched
        let edited = apply_span_edit(
            &mp,
            &SpanEditRequest {
                span: info.multipart_parts[1].span.unwrap(),
                replacement_text: Some("updated".to_string()),
                replacement_base64: None,
                reencode_ops: Vec::new(),
                json_escape_string: false,
                auto_content_length: false,
                newline_mode: NewlineMode::Preserve,
            },
        )
        .unwrap();
        assert!(edited
            .raw_bytes
            .windows(6)
            .any(|w| w == [0x89, b'P', b'N', b'G', 0x00, 0xff]));
        assert!(String::from_utf8_lossy(&edited.raw_bytes).contains("updated"));

        // Out-of-bounds span produces explicit error without panic
        let err = apply_span_edit(
            &mp,
            &SpanEditRequest {
                span: ByteSpan {
                    start: 10,
                    end: mp.len() + 5,
                },
                replacement_text: Some("x".into()),
                replacement_base64: None,
                reencode_ops: Vec::new(),
                json_escape_string: false,
                auto_content_length: false,
                newline_mode: NewlineMode::Preserve,
            },
        )
        .unwrap_err();
        assert!(matches!(err, InspectorError::InvalidSpan { .. }));

        // Compressed JSON body marks fields non-editable explicitly rather than mangling gzip bytes
        let gz_json = apply_single_bounded(
            br#"{"k":"v"}"#,
            &CodecOp::GzipCompress,
            DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES,
        )
        .unwrap();
        let mut resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n\r\n".to_vec();
        resp.extend_from_slice(&gz_json);
        let resp_info = inspect_http_message(&resp, DEFAULT_MAX_DECODED_BYTES);
        assert_eq!(resp_info.json_fields.len(), 1);
        assert!(!resp_info.json_fields[0].editable);
        assert!(resp_info.json_fields[0].span.is_none());
        assert!(resp_info.json_fields[0].edit_note.is_some());
    }
}
