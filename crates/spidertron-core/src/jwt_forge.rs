//! Editing and re-signing JSON Web Tokens (compact JWS).
//!
//! A segment that is not edited keeps its exact bytes, including non-canonical base64url and
//! JSON whitespace. An edited header or payload is re-serialized compactly; object members come
//! out sorted by name because this workspace's JSON maps are ordered maps.
//!
//! RSA, ECDSA and Ed25519 use `ring`. ring refuses RSA keys shorter than 2048 bits, so forging
//! with a weaker RSA key is not supported here.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use ring::signature::{self, KeyPair};
use serde::Serialize;
use serde_json::Value;
use std::ops::Range;

/// Locate one compact Bearer token in the raw Authorization header. Header and body bytes are
/// never decoded or normalized; duplicate and folded Authorization headers are refused.
pub fn bearer_token_range(raw_request: &[u8]) -> Result<Range<usize>, String> {
    let (headers_end, _, _) = crate::http::find_header_end(raw_request)
        .ok_or("the captured request has no complete header block")?;
    let mut start = 0;
    let mut first = true;
    let mut found = None;
    let mut preceding_authorization = false;
    while start < headers_end {
        let newline = raw_request[start..headers_end]
            .iter()
            .position(|b| *b == b'\n')
            .map(|offset| start + offset);
        let end = newline.unwrap_or(headers_end);
        let line_end = if end > start && raw_request[end - 1] == b'\r' { end - 1 } else { end };
        let line = &raw_request[start..line_end];
        if first {
            first = false;
        } else if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
            if preceding_authorization {
                return Err("folded Authorization headers are unsupported for JWT Replay".into());
            }
        } else if let Some(colon) = line.iter().position(|b| *b == b':') {
            preceding_authorization = line[..colon].eq_ignore_ascii_case(b"Authorization");
            if preceding_authorization {
                if found.is_some() {
                    return Err("the captured request has multiple Authorization headers".into());
                }
                let mut value_start = start + colon + 1;
                while value_start < line_end && matches!(raw_request[value_start], b' ' | b'\t') {
                    value_start += 1;
                }
                if line_end < value_start + 7
                    || !raw_request[value_start..value_start + 6].eq_ignore_ascii_case(b"Bearer")
                    || !matches!(raw_request[value_start + 6], b' ' | b'\t')
                {
                    return Err("the captured Authorization header is not Bearer".into());
                }
                let mut token_start = value_start + 7;
                while token_start < line_end && matches!(raw_request[token_start], b' ' | b'\t') {
                    token_start += 1;
                }
                let mut token_end = token_start;
                while token_end < line_end && !matches!(raw_request[token_end], b' ' | b'\t') {
                    token_end += 1;
                }
                if token_start == token_end
                    || raw_request[token_start..token_end]
                        .iter()
                        .any(|b| !b.is_ascii() || b.is_ascii_control())
                    || raw_request[token_end..line_end]
                        .iter()
                        .any(|b| !matches!(*b, b' ' | b'\t'))
                {
                    return Err("the captured Bearer token is malformed".into());
                }
                found = Some(token_start..token_end);
            }
        } else {
            preceding_authorization = false;
        }
        start = newline.map_or(headers_end, |offset| offset + 1);
    }
    found.ok_or_else(|| "the captured request has no Authorization header".into())
}

/// Replace only the token bytes; all other request bytes, including binary bodies, are retained.
pub fn replace_bearer_token(raw_request: &[u8], range: Range<usize>, token: &str) -> Vec<u8> {
    let mut result = Vec::with_capacity(raw_request.len() - range.len() + token.len());
    result.extend_from_slice(&raw_request[..range.start]);
    result.extend_from_slice(token.as_bytes());
    result.extend_from_slice(&raw_request[range.end..]);
    result
}

/// Extract one PEM private key from a captured text body. Terraform-style `\\n` line escapes
/// are accepted inside the PEM block; all surrounding artifact text is discarded.
pub fn extract_rsa_private_pem(body: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "captured key artifact is not UTF-8 text")?;
    let mut match_block = None;
    for label in ["RSA PRIVATE KEY", "PRIVATE KEY"] {
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        for (at, _) in text.match_indices(&begin) {
            if match_block.is_some() {
                return Err("captured artifact has more than one private key block".into());
            }
            let after = at + begin.len();
            let tail = text[after..].find(&end).ok_or("captured private key block has no end marker")?;
            match_block = Some((at, after + tail + end.len()));
        }
    }
    let (start, end) = match_block.ok_or("captured artifact has no RSA private key block")?;
    let block = text[start..end].replace("\\n", "\n");
    if block.len() > 64 * 1024 {
        return Err("captured private key exceeds 64 KiB".into());
    }
    // A successful signature proves the selected PEM is a usable RSA private key and the
    // existing ring minimum-size rule is met. The synthetic token is never returned or stored.
    let mode = SignMode::from_alg("RS256", Some(block.as_bytes().to_vec()))?;
    forge(
        &ForgeRequest { token: "eyJhbGciOiJSUzI1NiJ9.e30.x".into(), ..Default::default() },
        &mode,
    )
    .map_err(|_| "captured private key cannot sign RS256".to_string())?;
    Ok(block.into_bytes())
}

/// How the rebuilt token is signed.
#[derive(Clone)]
pub enum SignMode {
    /// Unsigned: the header's alg becomes `alg` (spelled as given, e.g. `none` or `NoNe`) and
    /// the signature is empty.
    None { alg: String },
    /// HS256, HS384 or HS512 with arbitrary key bytes (for example the exact bytes of a PEM file).
    Hmac { alg: String, key: Vec<u8> },
    /// RS256/384/512 or PS256/384/512 with an RSA private key (PKCS#8 or PKCS#1, PEM or DER).
    Rsa { alg: String, key: Vec<u8> },
    /// ES256 or ES384 with a PKCS#8 private key (PEM or DER).
    Ecdsa { alg: String, key: Vec<u8> },
    /// EdDSA (Ed25519) with a PKCS#8 private key (PEM or DER).
    EdDsa { key: Vec<u8> },
    /// Keep the original signature bytes, for servers that do not verify.
    Keep,
}

impl std::fmt::Debug for SignMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.describe())
    }
}

impl SignMode {
    /// Build a mode from an algorithm name and key bytes. `none` in any spelling is unsigned;
    /// `keep` keeps the old signature.
    pub fn from_alg(alg: &str, key: Option<Vec<u8>>) -> Result<Self, String> {
        let upper = alg.trim().to_ascii_uppercase();
        let need_key = |key: Option<Vec<u8>>| key.ok_or_else(|| format!("{alg} needs a key"));
        Ok(match upper.as_str() {
            "NONE" => SignMode::None { alg: alg.trim().to_string() },
            "KEEP" => SignMode::Keep,
            "HS256" | "HS384" | "HS512" => SignMode::Hmac { alg: upper, key: need_key(key)? },
            "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => SignMode::Rsa { alg: upper, key: need_key(key)? },
            "ES256" | "ES384" => SignMode::Ecdsa { alg: upper, key: need_key(key)? },
            "EDDSA" => SignMode::EdDsa { key: need_key(key)? },
            other => return Err(format!("unsupported algorithm '{other}'")),
        })
    }

    /// The alg header value this mode signs with, or None for Keep.
    pub fn alg(&self) -> Option<&str> {
        match self {
            SignMode::None { alg } | SignMode::Hmac { alg, .. } | SignMode::Rsa { alg, .. } | SignMode::Ecdsa { alg, .. } => Some(alg),
            SignMode::EdDsa { .. } => Some("EdDSA"),
            SignMode::Keep => None,
        }
    }

    fn describe(&self) -> String {
        match self.alg() {
            Some(alg) => format!("SignMode({alg}, key redacted)"),
            None => "SignMode(keep)".into(),
        }
    }
}

/// Which part of the token an edit applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtPart {
    Header,
    Payload,
}

/// One edit: set a value at a path (`role`, `user.roles[0]`) or delete it.
#[derive(Debug, Clone)]
pub enum JwtEdit {
    Set { part: JwtPart, path: String, value: Value },
    Delete { part: JwtPart, path: String },
}

impl JwtEdit {
    /// Parse `path=value`; the value is JSON when it parses as JSON, otherwise a string.
    pub fn parse_set(part: JwtPart, spec: &str) -> Result<Self, String> {
        let (path, raw) = spec.split_once('=').ok_or_else(|| format!("'{spec}' needs the form path=value"))?;
        let value = serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()));
        Ok(JwtEdit::Set { part, path: path.trim().to_string(), value })
    }
}

#[derive(Debug, Clone, Default)]
pub struct ForgeRequest {
    pub token: String,
    /// Replace the whole header JSON.
    pub header_json: Option<String>,
    /// Replace the whole payload (any text; usually JSON).
    pub payload_json: Option<String>,
    pub edits: Vec<JwtEdit>,
    /// Do not change the header's alg to match the signing mode.
    pub keep_alg: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ForgeResult {
    pub token: String,
    pub header: Value,
    pub payload_text: String,
    pub header_changed: bool,
    pub payload_changed: bool,
    pub alg: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedJwt {
    pub header: Value,
    pub payload_text: String,
    pub payload_json: Option<Value>,
    /// Decoded signature length, or None when the signature segment is not base64url.
    pub signature_len: Option<usize>,
}

struct Segments<'a> {
    header: &'a str,
    payload: &'a str,
    signature: &'a str,
}

fn split(token: &str) -> Result<Segments<'_>, String> {
    let token = token.trim();
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("a compact JWS has 3 segments separated by dots, not {}", parts.len()));
    }
    Ok(Segments { header: parts[0], payload: parts[1], signature: parts[2] })
}

fn b64d(segment: &str, what: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(segment.trim_end_matches('='))
        .map_err(|_| format!("the {what} segment is not base64url"))
}

pub fn decode(token: &str) -> Result<DecodedJwt, String> {
    let seg = split(token)?;
    let header: Value = serde_json::from_slice(&b64d(seg.header, "header")?).map_err(|_| "the header is not JSON".to_string())?;
    let payload = b64d(seg.payload, "payload")?;
    Ok(DecodedJwt {
        header,
        payload_text: String::from_utf8_lossy(&payload).into_owned(),
        payload_json: serde_json::from_slice(&payload).ok(),
        signature_len: b64d(seg.signature, "signature").ok().map(|s| s.len()),
    })
}

enum Step {
    Key(String),
    Index(usize),
}

fn parse_path(path: &str) -> Result<Vec<Step>, String> {
    let mut steps = Vec::new();
    for piece in path.split('.') {
        let (name, mut rest) = match piece.find('[') {
            Some(i) => (&piece[..i], &piece[i..]),
            None => (piece, ""),
        };
        if !name.is_empty() {
            steps.push(Step::Key(name.to_string()));
        }
        while let Some(stripped) = rest.strip_prefix('[') {
            let end = stripped.find(']').ok_or_else(|| format!("unclosed [ in path '{path}'"))?;
            let index = stripped[..end].parse().map_err(|_| format!("bad index in path '{path}'"))?;
            steps.push(Step::Index(index));
            rest = &stripped[end + 1..];
        }
        if !rest.is_empty() {
            return Err(format!("cannot parse path '{path}'"));
        }
    }
    if steps.is_empty() {
        return Err("empty path".into());
    }
    Ok(steps)
}

fn apply_edit(root: &mut Value, path: &str, value: Option<Value>) -> Result<(), String> {
    let steps = parse_path(path)?;
    let (last, parents) = steps.split_last().expect("nonempty");
    let mut node = root;
    for step in parents {
        node = match step {
            Step::Key(k) => {
                let obj = node.as_object_mut().ok_or_else(|| format!("'{path}': not an object at '{k}'"))?;
                obj.entry(k.clone()).or_insert_with(|| Value::Object(Default::default()))
            }
            Step::Index(i) => node
                .as_array_mut()
                .and_then(|a| a.get_mut(*i))
                .ok_or_else(|| format!("'{path}': no array element {i}"))?,
        };
    }
    match (last, value) {
        (Step::Key(k), Some(v)) => {
            node.as_object_mut().ok_or_else(|| format!("'{path}': parent is not an object"))?.insert(k.clone(), v);
        }
        (Step::Key(k), None) => {
            node.as_object_mut().ok_or_else(|| format!("'{path}': parent is not an object"))?.remove(k);
        }
        (Step::Index(i), Some(v)) => {
            let arr = node.as_array_mut().ok_or_else(|| format!("'{path}': parent is not an array"))?;
            if *i == arr.len() {
                arr.push(v);
            } else {
                *arr.get_mut(*i).ok_or_else(|| format!("'{path}': no array element {i}"))? = v;
            }
        }
        (Step::Index(i), None) => {
            let arr = node.as_array_mut().ok_or_else(|| format!("'{path}': parent is not an array"))?;
            if *i >= arr.len() {
                return Err(format!("'{path}': no array element {i}"));
            }
            arr.remove(*i);
        }
    }
    Ok(())
}

/// Edit and re-sign a token.
pub fn forge(req: &ForgeRequest, mode: &SignMode) -> Result<ForgeResult, String> {
    let seg = split(&req.token)?;
    let header_bytes = match &req.header_json {
        Some(text) => text.as_bytes().to_vec(),
        None => b64d(seg.header, "header")?,
    };
    let mut header: Value = serde_json::from_slice(&header_bytes).map_err(|_| "the header is not a JSON object".to_string())?;
    if !header.is_object() {
        return Err("the header is not a JSON object".into());
    }
    let mut header_changed = req.header_json.is_some();
    let payload_bytes = match &req.payload_json {
        Some(text) => text.as_bytes().to_vec(),
        None => b64d(seg.payload, "payload")?,
    };
    let mut payload_changed = req.payload_json.is_some();
    let mut payload_value: Option<Value> = None;
    for edit in &req.edits {
        let (part, path, value) = match edit {
            JwtEdit::Set { part, path, value } => (*part, path, Some(value.clone())),
            JwtEdit::Delete { part, path } => (*part, path, None),
        };
        match part {
            JwtPart::Header => {
                apply_edit(&mut header, path, value)?;
                header_changed = true;
            }
            JwtPart::Payload => {
                if payload_value.is_none() {
                    payload_value = Some(
                        serde_json::from_slice(&payload_bytes).map_err(|_| "the payload is not JSON, so it cannot be edited by path".to_string())?,
                    );
                }
                apply_edit(payload_value.as_mut().expect("set above"), path, value)?;
                payload_changed = true;
            }
        }
    }
    if let (Some(alg), false) = (mode.alg(), req.keep_alg) {
        if header.get("alg").and_then(Value::as_str) != Some(alg) {
            header["alg"] = Value::String(alg.to_string());
            header_changed = true;
        }
    }
    let header_segment = if header_changed {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).map_err(|e| e.to_string())?)
    } else {
        seg.header.to_string()
    };
    let payload_segment = match (&payload_value, payload_changed) {
        (Some(v), _) => URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).map_err(|e| e.to_string())?),
        (None, true) => URL_SAFE_NO_PAD.encode(&payload_bytes),
        (None, false) => seg.payload.to_string(),
    };
    let signing_input = format!("{header_segment}.{payload_segment}");
    let signature = match mode {
        SignMode::Keep => seg.signature.to_string(),
        _ => URL_SAFE_NO_PAD.encode(sign(signing_input.as_bytes(), mode)?),
    };
    let payload_text = match &payload_value {
        Some(v) => serde_json::to_string(v).unwrap_or_default(),
        None => String::from_utf8_lossy(&payload_bytes).into_owned(),
    };
    Ok(ForgeResult {
        token: format!("{signing_input}.{signature}"),
        header,
        payload_text,
        header_changed,
        payload_changed,
        alg: mode.alg().map(str::to_string),
    })
}

/// Turn PEM text into DER, or pass DER through. Returns the PEM label if there was one.
pub fn key_der(key: &[u8]) -> Result<(Vec<u8>, Option<String>), String> {
    let Ok(text) = std::str::from_utf8(key) else {
        return Ok((key.to_vec(), None));
    };
    let Some(begin) = text.find("-----BEGIN ") else {
        return Ok((key.to_vec(), None));
    };
    let after = &text[begin + 11..];
    let label_end = after.find("-----").ok_or("malformed PEM header")?;
    let label = after[..label_end].to_string();
    let body_start = begin + 11 + label_end + 5;
    let end_marker = format!("-----END {label}-----");
    let body_end = text[body_start..].find(&end_marker).ok_or("PEM block has no END line")? + body_start;
    let body: String = text[body_start..body_end].chars().filter(|c| !c.is_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(body).map_err(|_| "PEM body is not base64")?;
    Ok((der, Some(label)))
}

fn sign(input: &[u8], mode: &SignMode) -> Result<Vec<u8>, String> {
    let rng = ring::rand::SystemRandom::new();
    match mode {
        SignMode::None { .. } => Ok(Vec::new()),
        SignMode::Keep => Err("keep has no signing step".into()),
        SignMode::Hmac { alg, key } => Ok(hmac_bytes(alg, key, input)),
        SignMode::Rsa { alg, key } => {
            let (der, label) = key_der(key)?;
            let pair = if label.as_deref() == Some("RSA PRIVATE KEY") {
                signature::RsaKeyPair::from_der(&der)
            } else {
                signature::RsaKeyPair::from_pkcs8(&der).or_else(|_| signature::RsaKeyPair::from_der(&der))
            }
            .map_err(|e| format!("cannot use the RSA private key ({e}); keys shorter than 2048 bits are not supported"))?;
            let padding: &'static dyn signature::RsaEncoding = match alg.as_str() {
                "RS256" => &signature::RSA_PKCS1_SHA256,
                "RS384" => &signature::RSA_PKCS1_SHA384,
                "RS512" => &signature::RSA_PKCS1_SHA512,
                "PS256" => &signature::RSA_PSS_SHA256,
                "PS384" => &signature::RSA_PSS_SHA384,
                _ => &signature::RSA_PSS_SHA512,
            };
            let mut out = vec![0u8; pair.public().modulus_len()];
            pair.sign(padding, &rng, input, &mut out).map_err(|_| "RSA signing failed".to_string())?;
            Ok(out)
        }
        SignMode::Ecdsa { alg, key } => {
            let (der, _) = key_der(key)?;
            let algorithm = if alg == "ES256" { &signature::ECDSA_P256_SHA256_FIXED_SIGNING } else { &signature::ECDSA_P384_SHA384_FIXED_SIGNING };
            let pair = signature::EcdsaKeyPair::from_pkcs8(algorithm, &der, &rng)
                .map_err(|e| format!("cannot use the EC private key ({e}); give a PKCS#8 key for the right curve"))?;
            Ok(pair.sign(&rng, input).map_err(|_| "ECDSA signing failed".to_string())?.as_ref().to_vec())
        }
        SignMode::EdDsa { key } => {
            let (der, _) = key_der(key)?;
            let pair = signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
                .map_err(|e| format!("cannot use the Ed25519 private key ({e}); give a PKCS#8 key"))?;
            Ok(pair.sign(input).as_ref().to_vec())
        }
    }
}

fn hmac_bytes(alg: &str, key: &[u8], input: &[u8]) -> Vec<u8> {
    macro_rules! mac {
        ($d:ty) => {{
            let mut mac = Hmac::<$d>::new_from_slice(key).expect("HMAC takes any key length");
            mac.update(input);
            mac.finalize().into_bytes().to_vec()
        }};
    }
    match alg {
        "HS256" => mac!(sha2::Sha256),
        "HS384" => mac!(sha2::Sha384),
        _ => mac!(sha2::Sha512),
    }
}

/// Read a DER length; returns (length, header size).
fn der_len(bytes: &[u8]) -> Option<(usize, usize)> {
    let first = *bytes.first()?;
    if first < 0x80 {
        return Some((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || bytes.len() < 1 + count {
        return None;
    }
    let len = bytes[1..=count].iter().fold(0usize, |acc, b| (acc << 8) | *b as usize);
    Some((len, 1 + count))
}

/// The subjectPublicKey bits of a SubjectPublicKeyInfo.
fn spki_public_key_bits(der: &[u8]) -> Option<Vec<u8>> {
    // SEQUENCE { AlgorithmIdentifier SEQUENCE, BIT STRING }
    if der.first()? != &0x30 {
        return None;
    }
    let (_, h) = der_len(&der[1..])?;
    let mut rest = &der[1 + h..];
    if rest.first()? != &0x30 {
        return None;
    }
    let (alg_len, ah) = der_len(&rest[1..])?;
    rest = rest.get(1 + ah + alg_len..)?;
    if rest.first()? != &0x03 {
        return None;
    }
    let (bits_len, bh) = der_len(&rest[1..])?;
    let bits = rest.get(1 + bh..1 + bh + bits_len)?;
    if bits.first()? != &0 {
        return None;
    }
    Some(bits[1..].to_vec())
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyResult {
    pub alg: String,
    pub valid: bool,
    pub reason: String,
}

/// Verify a token's signature with a secret (HS*) or a public or private key (RS*, PS*, ES*,
/// EdDSA; PEM or DER, SPKI public keys or PKCS#8 private keys).
pub fn verify(token: &str, key: &[u8]) -> Result<VerifyResult, String> {
    let seg = split(token)?;
    let header: Value = serde_json::from_slice(&b64d(seg.header, "header")?).map_err(|_| "the header is not JSON".to_string())?;
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or("").to_string();
    let signature = b64d(seg.signature, "signature")?;
    let input = format!("{}.{}", seg.header, seg.payload);
    let result = |valid: bool, reason: &str| Ok(VerifyResult { alg: alg.clone(), valid, reason: reason.to_string() });
    let upper = alg.to_ascii_uppercase();
    if upper == "NONE" {
        return result(false, "the token is unsigned (alg none)");
    }
    if upper.starts_with("HS") {
        let expected = sign(input.as_bytes(), &SignMode::from_alg(&upper, Some(key.to_vec()))?)?;
        let equal = expected.len() == signature.len() && expected.iter().zip(&signature).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0;
        return result(equal, if equal { "HMAC matches" } else { "HMAC does not match this key" });
    }
    let (der, label) = key_der(key)?;
    let public: Vec<u8> = match label.as_deref() {
        Some("PUBLIC KEY") => spki_public_key_bits(&der).ok_or("cannot read the public key")?,
        Some("RSA PUBLIC KEY") => der.clone(),
        _ => {
            // A private key: derive its public half.
            let rng = ring::rand::SystemRandom::new();
            if upper.starts_with("RS") || upper.starts_with("PS") {
                let pair = if label.as_deref() == Some("RSA PRIVATE KEY") {
                    signature::RsaKeyPair::from_der(&der)
                } else {
                    signature::RsaKeyPair::from_pkcs8(&der)
                }
                .map_err(|e| format!("cannot read the RSA key ({e})"))?;
                pair.public().as_ref().to_vec()
            } else if upper == "ES256" || upper == "ES384" {
                let algorithm = if upper == "ES256" { &signature::ECDSA_P256_SHA256_FIXED_SIGNING } else { &signature::ECDSA_P384_SHA384_FIXED_SIGNING };
                match signature::EcdsaKeyPair::from_pkcs8(algorithm, &der, &rng) {
                    Ok(pair) => pair.public_key().as_ref().to_vec(),
                    Err(_) => spki_public_key_bits(&der).ok_or("cannot read the EC key")?,
                }
            } else if upper == "EDDSA" {
                match signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der) {
                    Ok(pair) => pair.public_key().as_ref().to_vec(),
                    Err(_) => spki_public_key_bits(&der).ok_or("cannot read the Ed25519 key")?,
                }
            } else {
                return Err(format!("unsupported algorithm '{alg}'"));
            }
        }
    };
    let algorithm: &dyn signature::VerificationAlgorithm = match upper.as_str() {
        "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
        "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
        "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
        "PS256" => &signature::RSA_PSS_2048_8192_SHA256,
        "PS384" => &signature::RSA_PSS_2048_8192_SHA384,
        "PS512" => &signature::RSA_PSS_2048_8192_SHA512,
        "ES256" => &signature::ECDSA_P256_SHA256_FIXED,
        "ES384" => &signature::ECDSA_P384_SHA384_FIXED,
        "EDDSA" => &signature::ED25519,
        _ => return Err(format!("unsupported algorithm '{alg}'")),
    };
    let ok = signature::UnparsedPublicKey::new(algorithm, &public).verify(input.as_bytes(), &signature).is_ok();
    result(ok, if ok { "signature is valid for this key" } else { "signature does not verify with this key" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captured_bearer_replacement_preserves_every_other_wire_byte() {
        let raw = b"POST /login HTTP/1.1\r\nHoST: x\r\naUtHoRiZaTiOn:\tBeArEr  aaa.bbb.ccc \t\r\nX-Duplicate: one\r\nX-Duplicate: two\r\nContent-Length: 3\r\n\r\n\x00\xff\x7f";
        let range = bearer_token_range(raw).unwrap();
        assert_eq!(&raw[range.clone()], b"aaa.bbb.ccc");
        let edited = replace_bearer_token(raw, range, "xxx.yyy.");
        assert_eq!(edited, raw.windows(11).position(|w| w == b"aaa.bbb.ccc").map(|at| {
            let mut expected = raw[..at].to_vec();
            expected.extend_from_slice(b"xxx.yyy.");
            expected.extend_from_slice(&raw[at + 11..]);
            expected
        }).unwrap());
        assert!(edited.ends_with(b"\r\n\r\n\x00\xff\x7f"));
    }

    #[test]
    fn captured_bearer_rejects_ambiguous_or_malformed_headers() {
        for raw in [
            &b"GET / HTTP/1.1\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nAuthorization: Basic a\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nAuthorization: Bearer a.b.c\r\nAuthorization: Bearer d.e.f\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nAuthorization: Bearer a.b.c\r\n more\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nAuthorization: Bearer a.b.c junk\r\n\r\n"[..],
        ] {
            assert!(bearer_token_range(raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn captured_bearer_allows_unrelated_folded_header_without_normalizing_it() {
        let raw = b"POST /login HTTP/1.1\r\nUser-Agent: first\r\n second\r\nAuthorization: Bearer aaa.bbb.ccc\r\nX-Note: first\r\n\tsecond\r\nContent-Length: 1\r\n\r\n\xff";
        let range = bearer_token_range(raw).unwrap();
        let edited = replace_bearer_token(raw, range, "xxx.yyy.");
        let expected = b"POST /login HTTP/1.1\r\nUser-Agent: first\r\n second\r\nAuthorization: Bearer xxx.yyy.\r\nX-Note: first\r\n\tsecond\r\nContent-Length: 1\r\n\r\n\xff";
        assert_eq!(edited, expected);
    }

    #[test]
    fn captured_rsa_pem_extraction_is_bounded_and_unambiguous() {
        let pem = fixture("rfc7515_a2_private_pkcs8.pem");
        // Git can check text fixtures out with CRLF on Windows. The extractor stops
        // at the END marker, so the expected bytes omit either trailing newline.
        let expected = pem
            .strip_suffix(b"\r\n")
            .or_else(|| pem.strip_suffix(b"\n"))
            .unwrap();
        let wrapped = [b"resource \"key\" {\n".as_slice(), pem.as_slice(), b"\n}\n"].concat();
        assert_eq!(extract_rsa_private_pem(&wrapped).unwrap(), expected);
        let escaped = String::from_utf8(pem.clone()).unwrap().replace('\n', "\\n");
        let wrapped = format!("private_key = \"{escaped}\"");
        assert_eq!(extract_rsa_private_pem(wrapped.as_bytes()).unwrap(), expected);
        let crlf = String::from_utf8(pem.clone()).unwrap().replace("\r\n", "\n").replace('\n', "\r\n");
        assert_eq!(extract_rsa_private_pem(crlf.as_bytes()).unwrap(), crlf.as_bytes().strip_suffix(b"\r\n").unwrap());
        assert!(extract_rsa_private_pem([pem.as_slice(), pem.as_slice()].concat().as_slice()).is_err());
        assert!(extract_rsa_private_pem(b"-----BEGIN PRIVATE KEY-----\\nnot-a-key\\n-----END PRIVATE KEY-----").is_err());
        assert!(extract_rsa_private_pem(&vec![b'a'; 64 * 1024 + 1]).is_err());
    }

    const A1: &str = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const A1_KEY: &str = "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";
    const A2_SIG: &str = "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw";
    const PAYLOAD_SEG: &str = "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/fixtures/jwt/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    #[test]
    fn hs256_matches_rfc7515_a1_and_keeps_unedited_segments() {
        let key = URL_SAFE_NO_PAD.decode(A1_KEY).unwrap();
        let out = forge(&ForgeRequest { token: A1.into(), ..Default::default() }, &SignMode::from_alg("HS256", Some(key.clone())).unwrap()).unwrap();
        assert_eq!(out.token, A1, "re-signing an unedited token reproduces the RFC signature byte for byte");
        assert!(!out.header_changed && !out.payload_changed);
        assert!(verify(A1, &key).unwrap().valid);
        assert!(!verify(A1, b"wrong").unwrap().valid);
    }

    #[test]
    fn rs256_matches_rfc7515_a2() {
        let token = format!("eyJhbGciOiJSUzI1NiJ9.{PAYLOAD_SEG}.x");
        for key in ["rfc7515_a2_private_pkcs8.pem", "rfc7515_a2_private_pkcs1.pem"] {
            let out = forge(&ForgeRequest { token: token.clone(), ..Default::default() }, &SignMode::from_alg("RS256", Some(fixture(key))).unwrap()).unwrap();
            assert_eq!(out.token.rsplit('.').next().unwrap(), A2_SIG, "{key}");
            assert!(verify(&out.token, &fixture("rfc7515_a2_public.pem")).unwrap().valid);
        }
        let ps = forge(&ForgeRequest { token: token.clone(), ..Default::default() }, &SignMode::from_alg("PS256", Some(fixture("rfc7515_a2_private_pkcs8.pem"))).unwrap()).unwrap();
        assert!(verify(&ps.token, &fixture("rfc7515_a2_public.pem")).unwrap().valid);
        assert_eq!(decode(&ps.token).unwrap().header["alg"], "PS256");
    }

    #[test]
    fn es256_verifies_rfc7515_a3_and_signs() {
        let a3 = format!("eyJhbGciOiJFUzI1NiJ9.{PAYLOAD_SEG}.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q");
        assert!(verify(&a3, &fixture("rfc7515_a3_public.pem")).unwrap().valid);
        let forged = forge(
            &ForgeRequest { token: a3.clone(), edits: vec![JwtEdit::parse_set(JwtPart::Payload, "iss=mallory").unwrap()], ..Default::default() },
            &SignMode::from_alg("ES256", Some(fixture("rfc7515_a3_private_pkcs8.pem"))).unwrap(),
        )
        .unwrap();
        assert!(verify(&forged.token, &fixture("rfc7515_a3_public.pem")).unwrap().valid);
        assert!(verify(&forged.token, &fixture("rfc7515_a3_private_pkcs8.pem")).unwrap().valid, "a private key can verify too");
        assert_eq!(decode(&forged.token).unwrap().payload_json.unwrap()["iss"], "mallory");
    }

    #[test]
    fn eddsa_matches_rfc8037_a4() {
        let token = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.x";
        let out = forge(&ForgeRequest { token: token.into(), ..Default::default() }, &SignMode::from_alg("EdDSA", Some(fixture("rfc8037_a1_private_pkcs8.pem"))).unwrap()).unwrap();
        assert_eq!(out.token, "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg");
        assert!(verify(&out.token, &fixture("rfc8037_a1_public.pem")).unwrap().valid);
    }

    #[test]
    fn decode_tolerates_a_damaged_signature() {
        let decoded = decode(&format!("eyJhbGciOiJSUzI1NiJ9.{PAYLOAD_SEG}.x")).unwrap();
        assert_eq!(decoded.header["alg"], "RS256");
        assert_eq!(decoded.signature_len, None);
        assert_eq!(decode(A1).unwrap().signature_len, Some(32));
    }

    #[test]
    fn edits_none_keep_and_key_confusion() {
        let edits = vec![
            JwtEdit::parse_set(JwtPart::Payload, "iss=admin").unwrap(),
            JwtEdit::parse_set(JwtPart::Payload, "roles=[\"user\"]").unwrap(),
            JwtEdit::parse_set(JwtPart::Payload, "roles[1]=\"admin\"").unwrap(),
            JwtEdit::parse_set(JwtPart::Payload, "profile.level=9").unwrap(),
            JwtEdit::Delete { part: JwtPart::Payload, path: "exp".into() },
            JwtEdit::parse_set(JwtPart::Header, "kid=../../dev/null").unwrap(),
        ];
        let unsigned = forge(&ForgeRequest { token: A1.into(), edits: edits.clone(), ..Default::default() }, &SignMode::from_alg("NoNe", None).unwrap()).unwrap();
        assert!(unsigned.token.ends_with('.'), "an unsigned token keeps the trailing dot");
        let decoded = decode(&unsigned.token).unwrap();
        assert_eq!(decoded.header["alg"], "NoNe");
        assert_eq!(decoded.header["kid"], "../../dev/null");
        let payload = decoded.payload_json.unwrap();
        assert_eq!(payload["iss"], "admin");
        assert_eq!(payload["roles"], serde_json::json!(["user", "admin"]));
        assert_eq!(payload["profile"]["level"], 9);
        assert!(payload.get("exp").is_none());

        let kept = forge(&ForgeRequest { token: A1.into(), edits: vec![JwtEdit::parse_set(JwtPart::Payload, "iss=eve").unwrap()], ..Default::default() }, &SignMode::Keep).unwrap();
        assert!(kept.token.starts_with("eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9."), "the header is untouched");
        assert!(kept.token.ends_with(".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));

        // HS256 signed with the exact bytes of an RSA public key file verifies with those bytes.
        let pem = fixture("rfc7515_a2_public.pem");
        let confused = forge(&ForgeRequest { token: format!("eyJhbGciOiJSUzI1NiJ9.{PAYLOAD_SEG}.x"), ..Default::default() }, &SignMode::from_alg("HS256", Some(pem.clone())).unwrap()).unwrap();
        assert_eq!(decode(&confused.token).unwrap().header["alg"], "HS256");
        assert!(verify(&confused.token, &pem).unwrap().valid);
        assert!(!verify(&confused.token, &pem[..pem.len() - 1]).unwrap().valid, "one byte less (no final newline) is a different key");

        assert!(format!("{:?}", SignMode::from_alg("HS256", Some(b"topsecret".to_vec())).unwrap()).contains("redacted"));
        assert!(forge(&ForgeRequest { token: "a.b".into(), ..Default::default() }, &SignMode::Keep).is_err());
        assert!(SignMode::from_alg("HS256", None).is_err());
    }
}
