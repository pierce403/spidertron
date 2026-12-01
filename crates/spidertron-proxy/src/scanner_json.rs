//! Byte-local insertion points for recorded JSON POST requests.
//! Parsing identifies string spans; mutation never reserializes the request.

use spidertron_core::http::{find_header_end, parse_raw_request};

const MAX_JSON_BODY: usize = 32 * 1024;
const MAX_JSON_DEPTH: usize = 32;
const MAX_FIELDS: usize = 64;

#[derive(Debug, Clone)]
pub(crate) struct JsonStringField {
    pub pointer: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct JsonNumberField {
    pub pointer: String,
    pub start: usize,
    pub end: usize,
}

struct JsonSpanParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    body_offset: usize,
    fields: Vec<JsonStringField>,
    numbers: Vec<JsonNumberField>,
}

impl JsonSpanParser<'_> {
    fn whitespace(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn string(&mut self) -> Option<(usize, usize, String)> {
        let start = self.pos;
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos += 1;
        while let Some(&byte) = self.bytes.get(self.pos) {
            match byte {
                b'\\' => self.pos += 2,
                b'"' => {
                    self.pos += 1;
                    let value = serde_json::from_slice(&self.bytes[start..self.pos]).ok()?;
                    return Some((start, self.pos, value));
                }
                _ => self.pos += 1,
            }
        }
        None
    }

    fn value(&mut self, pointer: &str, depth: usize) -> Option<()> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.whitespace();
        match self.bytes.get(self.pos)? {
            b'{' => {
                self.pos += 1;
                self.whitespace();
                if self.bytes.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    let (_, _, key) = self.string()?;
                    self.whitespace();
                    if self.bytes.get(self.pos) != Some(&b':') {
                        return None;
                    }
                    self.pos += 1;
                    let escaped = key.replace('~', "~0").replace('/', "~1");
                    self.value(&format!("{pointer}/{escaped}"), depth + 1)?;
                    self.whitespace();
                    match self.bytes.get(self.pos)? {
                        b',' => {
                            self.pos += 1;
                            self.whitespace();
                        }
                        b'}' => {
                            self.pos += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                self.whitespace();
                if self.bytes.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    return Some(());
                }
                let mut index = 0usize;
                loop {
                    self.value(&format!("{pointer}/{index}"), depth + 1)?;
                    index += 1;
                    self.whitespace();
                    match self.bytes.get(self.pos)? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
            }
            b'"' => {
                let (start, end, value) = self.string()?;
                if !value.is_empty() && self.fields.len() < MAX_FIELDS {
                    self.fields.push(JsonStringField {
                        pointer: pointer.to_string(),
                        start: self.body_offset + start,
                        end: self.body_offset + end,
                    });
                }
            }
            _ => {
                let start = self.pos;
                while let Some(&byte) = self.bytes.get(self.pos) {
                    if byte.is_ascii_whitespace() || matches!(byte, b',' | b']' | b'}') {
                        break;
                    }
                    self.pos += 1;
                }
                let token = &self.bytes[start..self.pos];
                if !token.is_empty()
                    && serde_json::from_slice::<serde_json::Number>(token).is_ok()
                    && self.numbers.len() < MAX_FIELDS
                {
                    self.numbers.push(JsonNumberField {
                        pointer: pointer.to_string(),
                        start: self.body_offset + start,
                        end: self.body_offset + self.pos,
                    });
                }
            }
        }
        Some(())
    }
}

fn json_value_fields(raw: &[u8]) -> Option<(Vec<JsonStringField>, Vec<JsonNumberField>)> {
    let request = parse_raw_request(raw).ok()?;
    if !request.method.eq_ignore_ascii_case("POST") {
        return None;
    }
    let content_types: Vec<_> = request
        .headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("content-type"))
        .collect();
    if content_types.len() != 1 {
        return None;
    }
    let content_type = content_types[0]
        .value
        .split(';')
        .next()?
        .trim()
        .to_ascii_lowercase();
    if content_type != "application/json"
        && !(content_type.starts_with("application/") && content_type.ends_with("+json"))
    {
        return None;
    }
    if request.headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("transfer-encoding")
            || header.name.eq_ignore_ascii_case("content-encoding")
    }) {
        return None;
    }
    let lengths: Vec<_> = request
        .headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("content-length"))
        .collect();
    if lengths.len() != 1 {
        return None;
    }
    let (_, offset, _) = find_header_end(raw)?;
    let body = raw.get(offset..)?;
    if body.is_empty()
        || body.len() > MAX_JSON_BODY
        || lengths[0].value.trim().parse::<usize>().ok()? != body.len()
    {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_slice(body).ok()?;
    if !parsed.is_object() && !parsed.is_array() {
        return None;
    }
    let mut parser = JsonSpanParser {
        bytes: body,
        pos: 0,
        body_offset: offset,
        fields: Vec::new(),
        numbers: Vec::new(),
    };
    parser.value("", 0)?;
    parser.whitespace();
    if parser.pos != body.len() {
        return None;
    }
    Some((parser.fields, parser.numbers))
}

pub(crate) fn json_string_fields(raw: &[u8]) -> Option<Vec<JsonStringField>> {
    let (fields, _) = json_value_fields(raw)?;
    (!fields.is_empty()).then_some(fields)
}

pub(crate) fn json_number_fields(raw: &[u8]) -> Option<Vec<JsonNumberField>> {
    let (_, fields) = json_value_fields(raw)?;
    (!fields.is_empty()).then_some(fields)
}

pub(crate) fn mutate_json_string(raw: &[u8], field_index: usize, value: &str) -> Option<Vec<u8>> {
    let fields = json_string_fields(raw)?;
    let field = fields.get(field_index)?;
    let encoded = serde_json::to_vec(value).ok()?;
    let mut changed = Vec::with_capacity(raw.len() + encoded.len());
    changed.extend_from_slice(&raw[..field.start]);
    changed.extend_from_slice(&encoded);
    changed.extend_from_slice(&raw[field.end..]);
    Some(changed)
}

/// Replace a numeric JSON scalar with a JSON string containing a predicate.
/// This deliberately changes the selected value's type while leaving every
/// other original wire byte untouched; true/false baseline comparison guards
/// against treating ordinary type-coercion differences as a SQL signal.
pub(crate) fn mutate_json_number_to_string(raw: &[u8], field_index: usize, value: &str) -> Option<Vec<u8>> {
    let fields = json_number_fields(raw)?;
    let field = fields.get(field_index)?;
    let encoded = serde_json::to_vec(value).ok()?;
    let mut changed = Vec::with_capacity(raw.len() + encoded.len());
    changed.extend_from_slice(&raw[..field.start]);
    changed.extend_from_slice(&encoded);
    changed.extend_from_slice(&raw[field.end..]);
    Some(changed)
}

#[cfg(test)]
mod tests {
    use super::{json_number_fields, json_string_fields, mutate_json_number_to_string, mutate_json_string};

    #[test]
    fn numeric_scalar_mutation_preserves_other_json_and_wire_bytes() {
        let body = br#" {"item":{"id":1,"keep":"yes"},"values":[true,0,1.5,-2,1e2]} "#;
        let raw = [format!("POST /api HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\n\r\n", body.len()).into_bytes(), body.to_vec()].concat();
        let fields = json_number_fields(&raw).unwrap();
        assert_eq!(fields.iter().map(|field| field.pointer.as_str()).collect::<Vec<_>>(), vec!["/item/id", "/values/1", "/values/2", "/values/3", "/values/4"]);
        let changed = mutate_json_number_to_string(&raw, 0, "1 AND 123=123").unwrap();
        assert!(changed.starts_with(&raw[..fields[0].start]));
        assert!(changed.ends_with(&raw[fields[0].end..]));
        let (_, offset, _) = spidertron_core::http::find_header_end(&changed).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&changed[offset..]).unwrap();
        assert_eq!(parsed["item"]["id"], "1 AND 123=123");
        assert_eq!(parsed["item"]["keep"], "yes");
        assert_eq!(parsed["values"], serde_json::json!([true, 0, 1.5, -2, 1e2]));
        assert!(json_number_fields(b"POST /api HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"id\":1}").is_none());
    }

    #[test]
    fn nested_string_mutation_preserves_wire_bytes_and_rejects_ambiguous_json() {
        let body = br#" {"item":{"name":"seed","keep":"x"},"list":[0,"blue"]} "#;
        let raw = [
            format!("POST /api/save HTTP/1.1\r\nHoSt: target.local\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nX-Dup: one\r\nX-Dup: two\r\nX-Binary: ", body.len()).into_bytes(),
            vec![0xff, b'\r', b'\n', b'\r', b'\n'], body.to_vec(),
        ].concat();
        let fields = json_string_fields(&raw).unwrap();
        assert_eq!(
            fields
                .iter()
                .map(|field| field.pointer.as_str())
                .collect::<Vec<_>>(),
            vec!["/item/name", "/item/keep", "/list/1"]
        );
        let changed = mutate_json_string(&raw, 0, "spdr_\"'><probe>\r\n").unwrap();
        assert!(changed.starts_with(&raw[..fields[0].start]));
        assert!(changed.ends_with(&raw[fields[0].end..]));
        let (_, offset, _) = spidertron_core::http::find_header_end(&changed).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&changed[offset..]).unwrap();
        assert_eq!(value["item"]["name"], "spdr_\"'><probe>\r\n");
        assert_eq!(value["item"]["keep"], "x");
        assert_eq!(value["list"][1], "blue");

        let duplicate_body = br#"{"a":"first","a":"second"}"#;
        let duplicate_keys = [
            format!("POST /api HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", duplicate_body.len()).into_bytes(),
            duplicate_body.to_vec(),
        ].concat();
        let fields = json_string_fields(&duplicate_keys).unwrap();
        assert_eq!(fields.len(), 2);
        let changed_second = mutate_json_string(&duplicate_keys, 1, "probe").unwrap();
        assert!(changed_second.ends_with(br#"{"a":"first","a":"probe"}"#));

        let mut wrong_length = raw.clone();
        let marker = format!("Content-Length: {}", body.len());
        let at = wrong_length
            .windows(marker.len())
            .position(|part| part == marker.as_bytes())
            .unwrap();
        wrong_length[at + marker.len() - 1] = b'0';
        assert!(json_string_fields(&wrong_length).is_none());
        let duplicate_length = raw
            .windows(b"\r\n\r\n".len())
            .position(|part| part == b"\r\n\r\n")
            .unwrap();
        let mut duplicate = raw[..duplicate_length].to_vec();
        duplicate.extend_from_slice(b"\r\nContent-Length: 2");
        duplicate.extend_from_slice(&raw[duplicate_length..]);
        assert!(json_string_fields(&duplicate).is_none());
    }

    #[test]
    fn rejects_non_json_and_unsafe_body_framing() {
        fn request(body: &[u8], content_type: &str, extra: &str) -> Vec<u8> {
            format!("POST /api HTTP/1.1\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra}\r\n", body.len())
                .into_bytes().into_iter().chain(body.iter().copied()).collect()
        }
        assert!(
            json_string_fields(&request(br#"{"name":"seed"}"#, "application/json", "")).is_some()
        );
        assert!(json_string_fields(&request(br#"{"name":"seed"}"#, "text/plain", "")).is_none());
        assert!(json_string_fields(&request(
            br#"{"name":"seed"}"#,
            "application/json",
            "Transfer-Encoding: chunked\r\n"
        ))
        .is_none());
        assert!(json_string_fields(&request(
            br#"{"name":"seed"}"#,
            "application/json",
            "Content-Encoding: gzip\r\n"
        ))
        .is_none());
        assert!(json_string_fields(&request(
            br#"{"name":"seed"}"#,
            "application/json",
            "Content-Type: application/json\r\n"
        ))
        .is_none());
        assert!(json_string_fields(&request(br#"{"name":bad}"#, "application/json", "")).is_none());
        assert!(json_string_fields(&request(br#""seed""#, "application/json", "")).is_none());
        assert!(json_string_fields(&request(br#"{"name":""}"#, "application/json", "")).is_none());
        let oversized = format!("{{\"name\":\"{}\"}}", "x".repeat(32 * 1024));
        assert!(
            json_string_fields(&request(oversized.as_bytes(), "application/json", "")).is_none()
        );
    }
}
