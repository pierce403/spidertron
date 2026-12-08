//! `multipart/form-data` bodies (RFC 7578 / RFC 2046) built byte for byte.
//!
//! A well-formed body is:
//!
//! ```text
//! [preamble CRLF] --B CRLF headers CRLF CRLF body CRLF --B ... CRLF --B-- [CRLF epilogue]
//! ```
//!
//! Part headers are `Content-Disposition: form-data; name="N"[; filename="F"]`, then
//! `Content-Type` when given, then any extra lines. Names and file names go between the
//! quotes unescaped, exactly as given. The line ending can be switched to LF or CR, the final
//! boundary can be left out and parts can be repeated, but only when asked.

use super::{invalid, printable, sha256_hex, BuildError, ByteValue, BytesInfo, RequestSpec, DEFAULT_MAX_BUILD_BYTES};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LineEnding {
    #[default]
    Crlf,
    Lf,
    Cr,
}

impl LineEnding {
    pub fn bytes(self) -> &'static [u8] {
        match self {
            LineEnding::Crlf => b"\r\n",
            LineEnding::Lf => b"\n",
            LineEnding::Cr => b"\r",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "crlf" => Some(LineEnding::Crlf),
            "lf" => Some(LineEnding::Lf),
            "cr" => Some(LineEnding::Cr),
            _ => None,
        }
    }
}

/// One part, with every field as raw bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultipartPart {
    pub name: Vec<u8>,
    /// Present for a file part; written between quotes exactly as given.
    pub filename: Option<Vec<u8>>,
    /// The part's Content-Type value.
    pub content_type: Option<Vec<u8>>,
    /// Extra header lines written after Content-Type, each as given.
    pub headers: Vec<Vec<u8>>,
    /// Replaces the whole Content-Disposition value (name and filename are then ignored).
    pub disposition: Option<Vec<u8>>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartOptions {
    /// Default: a random boundary that does not occur in any part.
    pub boundary: Option<String>,
    pub line_ending: LineEnding,
    /// Leave out the closing `--B--` delimiter (malformed on purpose).
    pub omit_final_boundary: bool,
    /// Zero-based part indexes to write twice in a row (malformed on purpose).
    pub duplicate_parts: Vec<usize>,
    pub preamble: Vec<u8>,
    pub epilogue: Vec<u8>,
    pub max_bytes: usize,
}

impl Default for MultipartOptions {
    fn default() -> Self {
        Self {
            boundary: None,
            line_ending: LineEnding::Crlf,
            omit_final_boundary: false,
            duplicate_parts: Vec::new(),
            preamble: Vec::new(),
            epilogue: Vec::new(),
            max_bytes: DEFAULT_MAX_BUILD_BYTES,
        }
    }
}

/// Where one written part sits in the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartLayout {
    /// Position in the written body, from 0.
    pub index: usize,
    /// Position in the given part list (equal to `index` unless parts were duplicated).
    pub source_index: usize,
    pub name: BytesInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<BytesInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Offset of the part's first header byte (just after the boundary line).
    pub headers_offset: usize,
    pub body_offset: usize,
    pub body_length: usize,
    pub body_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltMultipart {
    #[serde(skip)]
    pub body: Vec<u8>,
    /// The value for the request's Content-Type header.
    pub content_type: String,
    pub boundary: String,
    pub body_length: usize,
    pub body_sha256: String,
    pub parts: Vec<PartLayout>,
    /// The deliberate deviations requested (line ending, missing final boundary, ...).
    pub variants: Vec<String>,
    pub warnings: Vec<String>,
}

fn random_boundary() -> String {
    format!("----spidertron{}", uuid::Uuid::new_v4().simple())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// RFC 2046 `bchars`, 1 to 70 of them, not ending in a space.
fn boundary_is_rfc2046(b: &str) -> bool {
    !b.is_empty()
        && b.len() <= 70
        && !b.ends_with(' ')
        && b.bytes().all(|c| c.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&c))
}

fn describe_odd(what: &str, bytes: &[u8], warnings: &mut Vec<String>) {
    let mut odd = Vec::new();
    if bytes.contains(&b'"') {
        odd.push("a double quote");
    }
    if bytes.contains(&b'\r') || bytes.contains(&b'\n') {
        odd.push("CR/LF (it will start a new header line)");
    }
    if bytes.contains(&0) {
        odd.push("NUL");
    }
    if std::str::from_utf8(bytes).is_err() {
        odd.push("bytes that are not UTF-8");
    }
    if !odd.is_empty() {
        warnings.push(format!("{what} contains {}; written unescaped as given", odd.join(", ")));
    }
}

/// Build a `multipart/form-data` body.
pub fn build_multipart(parts: &[MultipartPart], options: &MultipartOptions) -> Result<BuiltMultipart, BuildError> {
    let mut warnings = Vec::new();
    let mut variants = Vec::new();
    let input: usize = parts
        .iter()
        .map(|p| p.body.len() + p.name.len() + p.filename.as_ref().map_or(0, Vec::len) + 256)
        .sum::<usize>()
        + options.preamble.len()
        + options.epilogue.len();
    if input > options.max_bytes {
        return Err(BuildError::TooLarge(options.max_bytes));
    }
    for &i in &options.duplicate_parts {
        if i >= parts.len() {
            return Err(invalid(format!("duplicate part {} does not exist (there are {} parts)", i + 1, parts.len())));
        }
    }
    let boundary = match &options.boundary {
        Some(b) => {
            if b.is_empty() {
                return Err(invalid("the boundary is empty"));
            }
            if b.contains('\r') || b.contains('\n') {
                return Err(invalid("the boundary may not contain CR or LF; it is also written in the Content-Type header"));
            }
            if !boundary_is_rfc2046(b) {
                warnings.push("the boundary is not RFC 2046 compliant (1-70 of letters, digits and '()+_,-./:=? , not ending in a space)".into());
            }
            let delimiter = format!("--{b}");
            for (i, p) in parts.iter().enumerate() {
                if contains(&p.body, delimiter.as_bytes()) {
                    warnings.push(format!("part {} body contains the boundary delimiter; receivers will split it there", i + 1));
                }
            }
            b.clone()
        }
        None => {
            let mut b = random_boundary();
            while parts.iter().any(|p| contains(&p.body, b.as_bytes())) {
                b = random_boundary();
            }
            b
        }
    };
    let nl = options.line_ending.bytes();
    match options.line_ending {
        LineEnding::Crlf => {}
        LineEnding::Lf => variants.push("line endings are LF, not CRLF".into()),
        LineEnding::Cr => variants.push("line endings are CR, not CRLF".into()),
    }
    if options.omit_final_boundary {
        variants.push("the closing boundary is missing".into());
    }
    if parts.is_empty() {
        warnings.push("no parts".into());
    }

    let mut order: Vec<usize> = Vec::new();
    for i in 0..parts.len() {
        order.push(i);
        for _ in options.duplicate_parts.iter().filter(|&&d| d == i) {
            order.push(i);
            variants.push(format!("part {} is written twice", i + 1));
        }
    }
    for (i, p) in parts.iter().enumerate() {
        let label = format!("part {}", i + 1);
        if p.disposition.is_none() {
            describe_odd(&format!("{label} name"), &p.name, &mut warnings);
            if let Some(f) = &p.filename {
                describe_odd(&format!("{label} filename"), f, &mut warnings);
                if f.starts_with(b"/") || f.starts_with(b"\\") || f.split(|c| *c == b'/' || *c == b'\\').any(|s| s == b"..") {
                    warnings.push(format!("{label} filename is absolute or has a .. component"));
                }
            }
        }
        if let Some(ct) = &p.content_type {
            if ct.contains(&b'\r') || ct.contains(&b'\n') {
                warnings.push(format!("{label} content type contains CR/LF; written as given"));
            }
        }
    }

    let delimiter = format!("--{boundary}").into_bytes();
    let mut body = Vec::with_capacity(input);
    if !options.preamble.is_empty() {
        body.extend_from_slice(&options.preamble);
        body.extend_from_slice(nl);
    }
    let mut layout = Vec::new();
    for (index, &source_index) in order.iter().enumerate() {
        let p = &parts[source_index];
        if index > 0 {
            body.extend_from_slice(nl);
        }
        body.extend_from_slice(&delimiter);
        body.extend_from_slice(nl);
        let headers_offset = body.len();
        body.extend_from_slice(b"Content-Disposition: ");
        match &p.disposition {
            Some(d) => body.extend_from_slice(d),
            None => {
                body.extend_from_slice(b"form-data; name=\"");
                body.extend_from_slice(&p.name);
                body.push(b'"');
                if let Some(f) = &p.filename {
                    body.extend_from_slice(b"; filename=\"");
                    body.extend_from_slice(f);
                    body.push(b'"');
                }
            }
        }
        body.extend_from_slice(nl);
        if let Some(ct) = &p.content_type {
            body.extend_from_slice(b"Content-Type: ");
            body.extend_from_slice(ct);
            body.extend_from_slice(nl);
        }
        for h in &p.headers {
            body.extend_from_slice(h);
            body.extend_from_slice(nl);
        }
        body.extend_from_slice(nl);
        let body_offset = body.len();
        body.extend_from_slice(&p.body);
        if body.len() > options.max_bytes {
            return Err(BuildError::TooLarge(options.max_bytes));
        }
        layout.push(PartLayout {
            index,
            source_index,
            name: BytesInfo::of(&p.name),
            filename: p.filename.as_deref().map(BytesInfo::of),
            content_type: p.content_type.as_deref().map(|c| printable(c).unwrap_or_else(|| String::from_utf8_lossy(c).into_owned())),
            headers_offset,
            body_offset,
            body_length: p.body.len(),
            body_sha256: sha256_hex(&p.body),
        });
    }
    if !options.omit_final_boundary {
        if !order.is_empty() {
            body.extend_from_slice(nl);
        }
        body.extend_from_slice(&delimiter);
        body.extend_from_slice(b"--");
        body.extend_from_slice(nl);
    }
    if !options.epilogue.is_empty() {
        body.extend_from_slice(&options.epilogue);
    }
    if body.len() > options.max_bytes {
        return Err(BuildError::TooLarge(options.max_bytes));
    }
    let content_type = if boundary.bytes().any(|c| !(c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.')) {
        format!("multipart/form-data; boundary=\"{boundary}\"")
    } else {
        format!("multipart/form-data; boundary={boundary}")
    };
    Ok(BuiltMultipart {
        body_length: body.len(),
        body_sha256: sha256_hex(&body),
        body,
        content_type,
        boundary,
        parts: layout,
        variants,
        warnings,
    })
}

/// JSON form of a multipart build: what the Control API and `build multipart --spec` take.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultipartSpec {
    #[serde(default)]
    pub parts: Vec<MultipartPartSpec>,
    #[serde(default)]
    pub boundary: Option<String>,
    #[serde(default)]
    pub line_ending: Option<LineEnding>,
    #[serde(default)]
    pub omit_final_boundary: bool,
    /// One-based part numbers to write twice.
    #[serde(default)]
    pub duplicate_parts: Vec<usize>,
    #[serde(default)]
    pub preamble: Option<ByteValue>,
    #[serde(default)]
    pub epilogue: Option<ByteValue>,
    /// Also wrap the body in a raw HTTP request.
    #[serde(default)]
    pub request: Option<RequestSpec>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultipartPartSpec {
    #[serde(default)]
    pub name: Option<ByteValue>,
    #[serde(default)]
    pub filename: Option<ByteValue>,
    #[serde(default)]
    pub content_type: Option<ByteValue>,
    #[serde(default)]
    pub headers: Vec<ByteValue>,
    #[serde(default)]
    pub disposition: Option<ByteValue>,
    #[serde(default)]
    pub body: Option<ByteValue>,
}

impl MultipartSpec {
    /// Resolve the byte values. `max_bytes` caps the build.
    pub fn resolve(&self, max_bytes: usize) -> Result<(Vec<MultipartPart>, MultipartOptions), BuildError> {
        let mut parts = Vec::with_capacity(self.parts.len());
        for (i, p) in self.parts.iter().enumerate() {
            let n = i + 1;
            let get = |v: &Option<ByteValue>, what: &str| v.as_ref().map(|v| v.to_bytes(&format!("part {n} {what}"))).transpose();
            let name = get(&p.name, "name")?;
            let disposition = get(&p.disposition, "disposition")?;
            if name.is_none() && disposition.is_none() {
                return Err(invalid(format!("part {n} needs a name (or a disposition)")));
            }
            parts.push(MultipartPart {
                name: name.unwrap_or_default(),
                filename: get(&p.filename, "filename")?,
                content_type: get(&p.content_type, "content_type")?,
                headers: p.headers.iter().map(|h| h.to_bytes(&format!("part {n} header"))).collect::<Result<_, _>>()?,
                disposition,
                body: get(&p.body, "body")?.unwrap_or_default(),
            });
        }
        let mut duplicate_parts = Vec::new();
        for &d in &self.duplicate_parts {
            if d == 0 {
                return Err(invalid("duplicate_parts are numbered from 1"));
            }
            duplicate_parts.push(d - 1);
        }
        let options = MultipartOptions {
            boundary: self.boundary.clone(),
            line_ending: self.line_ending.unwrap_or_default(),
            omit_final_boundary: self.omit_final_boundary,
            duplicate_parts,
            preamble: self.preamble.as_ref().map(|v| v.to_bytes("preamble")).transpose()?.unwrap_or_default(),
            epilogue: self.epilogue.as_ref().map(|v| v.to_bytes("epilogue")).transpose()?.unwrap_or_default(),
            max_bytes,
        };
        Ok((parts, options))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(name: &str, filename: Option<&[u8]>, ct: Option<&str>, body: &[u8]) -> MultipartPart {
        MultipartPart {
            name: name.as_bytes().to_vec(),
            filename: filename.map(<[u8]>::to_vec),
            content_type: ct.map(|c| c.as_bytes().to_vec()),
            body: body.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn a_well_formed_body_matches_the_rfc_layout_exactly() {
        let parts = [part("user", None, None, b"alice"), part("avatar", Some(b"a.png"), Some("image/png"), b"\x89PNG\x00\xff")];
        let opts = MultipartOptions { boundary: Some("XyZ".into()), ..Default::default() };
        let b = build_multipart(&parts, &opts).unwrap();
        let expected: &[u8] = b"--XyZ\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\x00\xff\r\n--XyZ--\r\n";
        assert_eq!(b.body, expected);
        assert_eq!(b.content_type, "multipart/form-data; boundary=XyZ");
        assert_eq!(b.parts.len(), 2);
        assert_eq!(&b.body[b.parts[1].body_offset..b.parts[1].body_offset + b.parts[1].body_length], b"\x89PNG\x00\xff");
        assert_eq!(&b.body[b.parts[0].headers_offset..b.parts[0].headers_offset + 20], b"Content-Disposition:");
        assert!(b.variants.is_empty());
        assert!(b.warnings.is_empty(), "{:?}", b.warnings);
    }

    #[test]
    fn hostile_filenames_are_written_exactly_and_flagged() {
        let name: &[u8] = b"../../etc/x.php\x00.png\"\r\nX-Injected: 1";
        let b = build_multipart(&[part("f", Some(name), Some("image/png"), b"x")], &MultipartOptions { boundary: Some("b".into()), ..Default::default() }).unwrap();
        let mut expected = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"".to_vec();
        expected.extend_from_slice(name);
        expected.extend_from_slice(b"\"\r\nContent-Type: image/png\r\n\r\nx\r\n--b--\r\n");
        assert_eq!(b.body, expected);
        let w = b.warnings.join("\n");
        assert!(w.contains("double quote") && w.contains("CR/LF") && w.contains("NUL") && w.contains(".. component"), "{w}");
        assert!(b.parts[0].filename.as_ref().unwrap().hex.is_some());
    }

    #[test]
    fn malformed_variants_only_when_requested() {
        let parts = [part("a", None, None, b"1"), part("b", None, None, b"2")];
        let opts = MultipartOptions {
            boundary: Some("q".into()),
            line_ending: LineEnding::Lf,
            omit_final_boundary: true,
            duplicate_parts: vec![0],
            preamble: b"pre".to_vec(),
            ..Default::default()
        };
        let b = build_multipart(&parts, &opts).unwrap();
        assert_eq!(
            b.body,
            b"pre\n--q\nContent-Disposition: form-data; name=\"a\"\n\n1\n--q\nContent-Disposition: form-data; name=\"a\"\n\n1\n--q\nContent-Disposition: form-data; name=\"b\"\n\n2"
        );
        assert_eq!(b.parts.iter().map(|p| p.source_index).collect::<Vec<_>>(), [0, 0, 1]);
        assert_eq!(b.variants.len(), 3, "{:?}", b.variants);
        assert!(build_multipart(&parts, &MultipartOptions { duplicate_parts: vec![5], ..Default::default() }).is_err());
    }

    #[test]
    fn extra_headers_disposition_override_and_epilogue() {
        let p = MultipartPart {
            disposition: Some(b"form-data; name=x; filename*=UTF-8''%2e%2e".to_vec()),
            headers: vec![b"Content-Transfer-Encoding: binary".to_vec()],
            body: b"z".to_vec(),
            ..Default::default()
        };
        let b = build_multipart(&[p], &MultipartOptions { boundary: Some("b".into()), epilogue: b"tail".to_vec(), ..Default::default() }).unwrap();
        assert_eq!(b.body, b"--b\r\nContent-Disposition: form-data; name=x; filename*=UTF-8''%2e%2e\r\nContent-Transfer-Encoding: binary\r\n\r\nz\r\n--b--\r\ntail");
    }

    #[test]
    fn boundaries_are_random_unique_or_checked() {
        let a = build_multipart(&[part("a", None, None, b"1")], &MultipartOptions::default()).unwrap();
        let b = build_multipart(&[part("a", None, None, b"1")], &MultipartOptions::default()).unwrap();
        assert_ne!(a.boundary, b.boundary);
        assert!(boundary_is_rfc2046(&a.boundary));
        let clash = build_multipart(&[part("a", None, None, b"x--zz y")], &MultipartOptions { boundary: Some("zz".into()), ..Default::default() }).unwrap();
        assert!(clash.warnings.iter().any(|w| w.contains("boundary delimiter")));
        let odd = build_multipart(&[], &MultipartOptions { boundary: Some("has space;semi".into()), ..Default::default() }).unwrap();
        assert_eq!(odd.content_type, "multipart/form-data; boundary=\"has space;semi\"");
        assert_eq!(odd.body, b"--has space;semi--\r\n");
        assert!(build_multipart(&[], &MultipartOptions { boundary: Some("a\r\nb".into()), ..Default::default() }).is_err());
        assert_eq!(
            build_multipart(&[part("a", None, None, &[0u8; 100])], &MultipartOptions { max_bytes: 64, ..Default::default() }).unwrap_err(),
            BuildError::TooLarge(64)
        );
    }

    #[test]
    fn json_specs_resolve_bytes_and_one_based_duplicates() {
        let spec: MultipartSpec = serde_json::from_str(
            r#"{"boundary":"b","line_ending":"lf","duplicate_parts":[1],
                "parts":[{"name":"f","filename":{"hex":"2e2e2f00"},"content_type":"text/plain","body":{"base64":"AP8="}}]}"#,
        )
        .unwrap();
        let (parts, opts) = spec.resolve(1024).unwrap();
        assert_eq!(parts[0].filename.as_deref(), Some(&b"../\x00"[..]));
        assert_eq!(parts[0].body, vec![0, 255]);
        assert_eq!(opts.duplicate_parts, vec![0]);
        assert_eq!(opts.line_ending, LineEnding::Lf);
        let bad: MultipartSpec = serde_json::from_str(r#"{"parts":[{"body":"x"}]}"#).unwrap();
        assert!(bad.resolve(1024).is_err());
        assert!(serde_json::from_str::<MultipartSpec>(r#"{"parts":[],"bogus":1}"#).is_err());
    }
}
