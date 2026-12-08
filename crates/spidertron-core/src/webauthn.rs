//! Offline WebAuthn structures for testing relying parties (C2).
//!
//! Builds the byte structures a WebAuthn client and authenticator produce: `clientDataJSON`,
//! `authenticatorData` (RP ID hash, flags, signature counter, optional attested credential data
//! with a COSE EC2 P-256 key), a `none`-format attestation object, and an ES256 assertion
//! signature. A small bounded CBOR encoder/decoder covers exactly what these structures need.
//!
//! Registration always creates a fresh random credential ID: this module never writes a key
//! under a credential ID that someone else already registered.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Authenticator data flag bits (WebAuthn Level 3, section 6.1).
pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_BE: u8 = 0x08;
pub const FLAG_BS: u8 = 0x10;
pub const FLAG_AT: u8 = 0x40;
pub const FLAG_ED: u8 = 0x80;

/// COSE algorithm identifier for ECDSA with SHA-256 (ES256).
pub const COSE_ALG_ES256: i64 = -7;

const MAX_CBOR_DEPTH: usize = 16;
const MAX_CBOR_ITEMS: usize = 4096;
/// Largest structure decoded or produced here.
pub const MAX_WEBAUTHN_BYTES: usize = 64 * 1024;

/// The CBOR data model subset WebAuthn uses: integers, byte and text strings, arrays, maps and
/// the simple values `false`, `true` and `null`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Cbor {
    Int(i64),
    Bytes(#[serde(serialize_with = "ser_b64url")] Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

fn ser_b64url<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
}

impl Cbor {
    pub fn text(s: &str) -> Self {
        Cbor::Text(s.to_string())
    }

    /// The value at `key` in a map.
    pub fn get(&self, key: &Cbor) -> Option<&Cbor> {
        match self {
            Cbor::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Cbor::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Cbor::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Cbor::Text(t) => Some(t),
            _ => None,
        }
    }
}

fn write_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let m = major << 5;
    if value < 24 {
        out.push(m | value as u8);
    } else if value <= 0xff {
        out.push(m | 24);
        out.push(value as u8);
    } else if value <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

/// Encode with definite lengths and shortest heads. Map entries keep the order given, so a
/// caller that needs CTAP2 canonical form supplies keys already sorted.
pub fn cbor_encode(value: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

fn encode_into(value: &Cbor, out: &mut Vec<u8>) {
    match value {
        Cbor::Int(i) if *i >= 0 => write_head(out, 0, *i as u64),
        Cbor::Int(i) => write_head(out, 1, (-1 - *i) as u64),
        Cbor::Bytes(b) => {
            write_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Cbor::Text(t) => {
            write_head(out, 3, t.len() as u64);
            out.extend_from_slice(t.as_bytes());
        }
        Cbor::Array(items) => {
            write_head(out, 4, items.len() as u64);
            for item in items {
                encode_into(item, out);
            }
        }
        Cbor::Map(entries) => {
            write_head(out, 5, entries.len() as u64);
            for (k, v) in entries {
                encode_into(k, out);
                encode_into(v, out);
            }
        }
        Cbor::Bool(false) => out.push(0xf4),
        Cbor::Bool(true) => out.push(0xf5),
        Cbor::Null => out.push(0xf6),
    }
}

/// Decode one data item from the start of `bytes`, returning it and the bytes it used.
/// Indefinite lengths, tags, floats and integers beyond `i64` are refused; nesting, item count
/// and input size are bounded.
pub fn cbor_decode(bytes: &[u8]) -> Result<(Cbor, usize), String> {
    if bytes.len() > MAX_WEBAUTHN_BYTES {
        return Err(format!("CBOR input is larger than {MAX_WEBAUTHN_BYTES} bytes"));
    }
    let mut decoder = Decoder { bytes, pos: 0, items: 0 };
    let value = decoder.item(0)?;
    Ok((value, decoder.pos))
}

/// Decode a buffer that must hold exactly one data item.
pub fn cbor_decode_exact(bytes: &[u8]) -> Result<Cbor, String> {
    let (value, used) = cbor_decode(bytes)?;
    if used != bytes.len() {
        return Err(format!("{} trailing bytes after the CBOR item", bytes.len() - used));
    }
    Ok(value)
}

struct Decoder<'a> {
    bytes: &'a [u8],
    pos: usize,
    items: usize,
}

impl Decoder<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let end = self.pos.checked_add(n).filter(|end| *end <= self.bytes.len())
            .ok_or("CBOR item runs past the end of its input")?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn head(&mut self) -> Result<(u8, u8, u64), String> {
        let first = self.take(1)?[0];
        let (major, info) = (first >> 5, first & 0x1f);
        let value = match info {
            0..=23 => info as u64,
            24 => self.take(1)?[0] as u64,
            25 => u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64,
            26 => u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64,
            27 => u64::from_be_bytes(self.take(8)?.try_into().unwrap()),
            31 => return Err("indefinite-length CBOR items are not supported".into()),
            _ => return Err(format!("reserved CBOR additional information {info}")),
        };
        Ok((major, info, value))
    }

    fn length(&self, value: u64) -> Result<usize, String> {
        let len = usize::try_from(value).map_err(|_| "CBOR length overflows".to_string())?;
        if len > self.bytes.len() - self.pos {
            return Err("CBOR length runs past the end of its input".into());
        }
        Ok(len)
    }

    fn item(&mut self, depth: usize) -> Result<Cbor, String> {
        if depth > MAX_CBOR_DEPTH {
            return Err(format!("CBOR nesting deeper than {MAX_CBOR_DEPTH}"));
        }
        self.items += 1;
        if self.items > MAX_CBOR_ITEMS {
            return Err(format!("more than {MAX_CBOR_ITEMS} CBOR items"));
        }
        let (major, info, value) = self.head()?;
        Ok(match major {
            0 => Cbor::Int(i64::try_from(value).map_err(|_| "CBOR integer exceeds i64".to_string())?),
            1 => {
                let n = i64::try_from(value).map_err(|_| "CBOR integer exceeds i64".to_string())?;
                Cbor::Int(-1 - n)
            }
            2 => {
                let len = self.length(value)?;
                Cbor::Bytes(self.take(len)?.to_vec())
            }
            3 => {
                let len = self.length(value)?;
                let raw = self.take(len)?;
                Cbor::Text(std::str::from_utf8(raw).map_err(|_| "CBOR text string is not UTF-8".to_string())?.to_string())
            }
            4 => {
                let len = self.length(value)?;
                let mut items = Vec::with_capacity(len.min(256));
                for _ in 0..len {
                    items.push(self.item(depth + 1)?);
                }
                Cbor::Array(items)
            }
            5 => {
                let len = self.length(value)?;
                let mut entries = Vec::with_capacity(len.min(256));
                for _ in 0..len {
                    let k = self.item(depth + 1)?;
                    let v = self.item(depth + 1)?;
                    if entries.iter().any(|(existing, _)| *existing == k) {
                        return Err("duplicate CBOR map key".into());
                    }
                    entries.push((k, v));
                }
                Cbor::Map(entries)
            }
            6 => return Err("CBOR tags are not supported".into()),
            _ => match info {
                20 => Cbor::Bool(false),
                21 => Cbor::Bool(true),
                22 => Cbor::Null,
                _ => return Err("CBOR floats and other simple values are not supported".into()),
            },
        })
    }
}

/// A COSE_Key for an EC2 P-256 ES256 public key, in CTAP2 canonical key order
/// (1 kty, 3 alg, -1 crv, -2 x, -3 y).
pub fn cose_ec2_p256_key(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    cbor_encode(&Cbor::Map(vec![
        (Cbor::Int(1), Cbor::Int(2)),
        (Cbor::Int(3), Cbor::Int(COSE_ALG_ES256)),
        (Cbor::Int(-1), Cbor::Int(1)),
        (Cbor::Int(-2), Cbor::Bytes(x.to_vec())),
        (Cbor::Int(-3), Cbor::Bytes(y.to_vec())),
    ]))
}

/// The `(x, y)` coordinates of a COSE EC2 P-256 ES256 key.
pub fn parse_cose_ec2_p256_key(key: &Cbor) -> Result<([u8; 32], [u8; 32]), String> {
    let field = |label: i64| key.get(&Cbor::Int(label));
    if field(1).and_then(Cbor::as_int) != Some(2) {
        return Err("COSE key type is not EC2 (kty 2)".into());
    }
    if field(3).and_then(Cbor::as_int) != Some(COSE_ALG_ES256) {
        return Err("COSE key algorithm is not ES256 (-7)".into());
    }
    if field(-1).and_then(Cbor::as_int) != Some(1) {
        return Err("COSE key curve is not P-256 (crv 1)".into());
    }
    let coordinate = |label: i64, name: &str| -> Result<[u8; 32], String> {
        field(label).and_then(Cbor::as_bytes).and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or_else(|| format!("COSE key {name} coordinate is not 32 bytes"))
    };
    Ok((coordinate(-2, "x")?, coordinate(-3, "y")?))
}

pub fn rp_id_hash(rp_id: &str) -> [u8; 32] {
    Sha256::digest(rp_id.as_bytes()).into()
}

/// Attested credential data included in registration authenticator data.
#[derive(Debug, Clone)]
pub struct AttestedCredential {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    pub cose_public_key: Vec<u8>,
}

/// `rpIdHash (32) || flags (1) || signCount (4, big-endian) || [attested credential data]`.
/// The AT flag is set exactly when attested credential data is present.
pub fn authenticator_data(rp_id: &str, flags: u8, sign_count: u32, attested: Option<&AttestedCredential>) -> Vec<u8> {
    let mut out = Vec::with_capacity(37 + attested.map_or(0, |a| 18 + a.credential_id.len() + a.cose_public_key.len()));
    out.extend_from_slice(&rp_id_hash(rp_id));
    let flags = if attested.is_some() { flags | FLAG_AT } else { flags & !FLAG_AT };
    out.push(flags & !FLAG_ED);
    out.extend_from_slice(&sign_count.to_be_bytes());
    if let Some(a) = attested {
        out.extend_from_slice(&a.aaguid);
        out.extend_from_slice(&(a.credential_id.len() as u16).to_be_bytes());
        out.extend_from_slice(&a.credential_id);
        out.extend_from_slice(&a.cose_public_key);
    }
    out
}

/// Authenticator data split into its fields.
#[derive(Debug, Clone, Serialize)]
pub struct ParsedAuthenticatorData {
    #[serde(serialize_with = "ser_b64url")]
    pub rp_id_hash: Vec<u8>,
    pub flags: u8,
    pub user_present: bool,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backed_up: bool,
    pub attested_credential_data: bool,
    pub extension_data: bool,
    pub sign_count: u32,
    pub aaguid_hex: Option<String>,
    #[serde(serialize_with = "ser_opt_b64url")]
    pub credential_id: Option<Vec<u8>>,
    pub credential_public_key: Option<Cbor>,
    #[serde(skip)]
    pub credential_public_key_xy: Option<([u8; 32], [u8; 32])>,
}

fn ser_opt_b64url<S: serde::Serializer>(bytes: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
    match bytes {
        Some(b) => s.serialize_str(&URL_SAFE_NO_PAD.encode(b)),
        None => s.serialize_none(),
    }
}

pub fn parse_authenticator_data(data: &[u8]) -> Result<ParsedAuthenticatorData, String> {
    if data.len() < 37 {
        return Err(format!("authenticator data is {} bytes; at least 37 are required", data.len()));
    }
    if data.len() > MAX_WEBAUTHN_BYTES {
        return Err("authenticator data is too large".into());
    }
    let flags = data[32];
    let mut parsed = ParsedAuthenticatorData {
        rp_id_hash: data[..32].to_vec(),
        flags,
        user_present: flags & FLAG_UP != 0,
        user_verified: flags & FLAG_UV != 0,
        backup_eligible: flags & FLAG_BE != 0,
        backed_up: flags & FLAG_BS != 0,
        attested_credential_data: flags & FLAG_AT != 0,
        extension_data: flags & FLAG_ED != 0,
        sign_count: u32::from_be_bytes(data[33..37].try_into().unwrap()),
        aaguid_hex: None,
        credential_id: None,
        credential_public_key: None,
        credential_public_key_xy: None,
    };
    let mut pos = 37;
    if parsed.attested_credential_data {
        if data.len() < pos + 18 {
            return Err("attested credential data is truncated".into());
        }
        parsed.aaguid_hex = Some(hex::encode(&data[pos..pos + 16]));
        let len = u16::from_be_bytes([data[pos + 16], data[pos + 17]]) as usize;
        pos += 18;
        if data.len() < pos + len {
            return Err("credential ID runs past the end of the authenticator data".into());
        }
        parsed.credential_id = Some(data[pos..pos + len].to_vec());
        pos += len;
        let (key, used) = cbor_decode(&data[pos..])?;
        parsed.credential_public_key_xy = parse_cose_ec2_p256_key(&key).ok();
        parsed.credential_public_key = Some(key);
        pos += used;
    }
    if parsed.extension_data {
        let (_, used) = cbor_decode(&data[pos..])?;
        pos += used;
    }
    if pos != data.len() {
        return Err(format!("{} unexpected trailing bytes in authenticator data", data.len() - pos));
    }
    Ok(parsed)
}

/// `clientDataJSON` in the member order of the WebAuthn "limited verification" serialization:
/// type, challenge, origin, crossOrigin (and topOrigin when cross-origin).
pub fn client_data_json(ceremony: Ceremony, challenge: &[u8], origin: &str, cross_origin: bool, top_origin: Option<&str>) -> String {
    let s = |v: &str| serde_json::to_string(v).unwrap_or_else(|_| "\"\"".into());
    let mut out = format!(
        "{{\"type\":{},\"challenge\":{},\"origin\":{},\"crossOrigin\":{}",
        s(ceremony.as_str()), s(&URL_SAFE_NO_PAD.encode(challenge)), s(origin), cross_origin,
    );
    if cross_origin {
        if let Some(top) = top_origin {
            out.push_str(&format!(",\"topOrigin\":{}", s(top)));
        }
    }
    out.push('}');
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ceremony {
    Create,
    Get,
}

impl Ceremony {
    pub fn as_str(&self) -> &'static str {
        match self {
            Ceremony::Create => "webauthn.create",
            Ceremony::Get => "webauthn.get",
        }
    }
}

/// A `none`-format attestation object: `{"fmt": "none", "attStmt": {}, "authData": ...}` with
/// keys in CTAP2 canonical order.
pub fn none_attestation_object(auth_data: &[u8]) -> Vec<u8> {
    cbor_encode(&Cbor::Map(vec![
        (Cbor::text("fmt"), Cbor::text("none")),
        (Cbor::text("attStmt"), Cbor::Map(Vec::new())),
        (Cbor::text("authData"), Cbor::Bytes(auth_data.to_vec())),
    ]))
}

/// The DER SubjectPublicKeyInfo of an uncompressed P-256 point, as `getPublicKey()` returns it.
pub fn p256_spki_der(uncompressed_point: &[u8]) -> Vec<u8> {
    let mut out = hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
    out.extend_from_slice(uncompressed_point);
    out
}

/// A P-256 signing key held as PKCS#8.
pub struct P256Key {
    pkcs8: Vec<u8>,
    pair: EcdsaKeyPair,
}

impl P256Key {
    pub fn generate() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| "could not generate a P-256 key".to_string())?;
        Self::from_pkcs8(doc.as_ref())
    }

    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, String> {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng)
            .map_err(|e| format!("not a P-256 PKCS#8 private key ({e})"))?;
        Ok(Self { pkcs8: pkcs8.to_vec(), pair })
    }

    /// Accepts a PEM `PRIVATE KEY` block, base64/base64url text of the DER, or raw DER bytes.
    pub fn from_any(input: &[u8]) -> Result<Self, String> {
        if input.first() == Some(&0x30) {
            return Self::from_pkcs8(input);
        }
        let text = std::str::from_utf8(input).map_err(|_| "key file is neither DER nor text".to_string())?;
        let body: String = if text.contains("-----BEGIN") {
            if !text.contains("BEGIN PRIVATE KEY") {
                return Err("only PKCS#8 \"PRIVATE KEY\" PEM blocks are accepted".into());
            }
            text.lines().filter(|l| !l.starts_with("-----")).collect()
        } else {
            text.chars().filter(|c| !c.is_whitespace()).collect()
        };
        let der = decode_b64_any(&body).map_err(|_| "key text is not base64 or base64url".to_string())?;
        Self::from_pkcs8(&der)
    }

    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// Uncompressed SEC1 point `04 || x || y`.
    pub fn public_point(&self) -> &[u8] {
        self.pair.public_key().as_ref()
    }

    pub fn xy(&self) -> ([u8; 32], [u8; 32]) {
        let p = self.public_point();
        (p[1..33].try_into().unwrap(), p[33..65].try_into().unwrap())
    }

    pub fn cose_public_key(&self) -> Vec<u8> {
        let (x, y) = self.xy();
        cose_ec2_p256_key(&x, &y)
    }

    /// ES256 signature (ASN.1 DER) over `message`.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.pair.sign(&SystemRandom::new(), message).map(|s| s.as_ref().to_vec())
            .map_err(|_| "signing failed".to_string())
    }
}

/// Decode standard or URL-safe base64, with or without padding.
pub fn decode_b64_any(text: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let trimmed = text.trim().trim_end_matches('=');
    let normalized: String = trimmed.chars().map(|c| match c { '-' => '+', '_' => '/', c => c }).collect();
    base64::engine::general_purpose::STANDARD_NO_PAD.decode(normalized)
}

pub fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn random_bytes(len: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; len];
    SystemRandom::new().fill(&mut out).map_err(|_| "random source failed".to_string())?;
    Ok(out)
}

/// Verify an ES256 DER signature against an uncompressed P-256 point.
pub fn verify_es256(public_point: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public_point).verify(message, signature).is_ok()
}

/// The data an assertion signature covers: `authenticatorData || SHA-256(clientDataJSON)`.
pub fn assertion_signed_data(auth_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
    let mut out = auth_data.to_vec();
    out.extend_from_slice(&Sha256::digest(client_data_json));
    out
}

/// A DER `SEQUENCE { INTEGER r, INTEGER s }` with random positive 32-byte integers: valid ASN.1
/// that will not verify, for testing how a relying party handles a well-formed bad signature.
pub fn malformed_der_signature() -> Result<Vec<u8>, String> {
    let der_int = |out: &mut Vec<u8>| -> Result<(), String> {
        let mut v = random_bytes(32)?;
        v[0] = (v[0] & 0x7f) | 0x40; // positive, no leading-zero padding needed, full length
        out.push(0x02);
        out.push(32);
        out.extend_from_slice(&v);
        Ok(())
    };
    let mut body = Vec::with_capacity(68);
    der_int(&mut body)?;
    der_int(&mut body)?;
    let mut out = vec![0x30, body.len() as u8];
    out.extend_from_slice(&body);
    Ok(out)
}

/// Parse a DER ECDSA signature into its `(r, s)` integer bytes; used to check structure.
pub fn parse_der_signature(sig: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    if sig.len() < 8 || sig[0] != 0x30 || sig[1] as usize != sig.len() - 2 || sig[1] & 0x80 != 0 {
        return Err("not a short-form DER SEQUENCE".into());
    }
    let mut pos = 2;
    let mut int = || -> Result<Vec<u8>, String> {
        if sig.get(pos) != Some(&0x02) {
            return Err("expected a DER INTEGER".into());
        }
        let len = *sig.get(pos + 1).ok_or("truncated INTEGER")? as usize;
        let value = sig.get(pos + 2..pos + 2 + len).ok_or("INTEGER runs past the signature")?.to_vec();
        if value.is_empty() || value[0] & 0x80 != 0 || (value.len() > 1 && value[0] == 0 && value[1] & 0x80 == 0) {
            return Err("INTEGER is negative or not minimally encoded".into());
        }
        pos += 2 + len;
        Ok(value)
    };
    let r = int()?;
    let s = int()?;
    if pos != sig.len() {
        return Err("trailing bytes after the signature".into());
    }
    Ok((r, s))
}

/// Options for building a registration response.
pub struct RegistrationInput<'a> {
    pub rp_id: &'a str,
    pub origin: &'a str,
    pub challenge: &'a [u8],
    pub user_verified: bool,
    pub user_present: bool,
    pub sign_count: u32,
    pub aaguid: [u8; 16],
    pub cross_origin: bool,
    pub top_origin: Option<&'a str>,
}

/// A `PublicKeyCredential` registration response in the JSON shape of
/// `PublicKeyCredential.toJSON()`, plus the generated credential for later assertions.
#[derive(Debug, Clone, Serialize)]
pub struct RegistrationOutput {
    pub id: String,
    #[serde(rename = "rawId")]
    pub raw_id: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub response: serde_json::Value,
    #[serde(rename = "authenticatorAttachment")]
    pub authenticator_attachment: &'static str,
    #[serde(rename = "clientExtensionResults")]
    pub client_extension_results: serde_json::Value,
}

pub fn build_registration(key: &P256Key, input: &RegistrationInput) -> Result<RegistrationOutput, String> {
    let credential_id = random_bytes(32)?;
    let mut flags = 0;
    if input.user_present { flags |= FLAG_UP; }
    if input.user_verified { flags |= FLAG_UV; }
    let attested = AttestedCredential {
        aaguid: input.aaguid,
        credential_id: credential_id.clone(),
        cose_public_key: key.cose_public_key(),
    };
    let auth_data = authenticator_data(input.rp_id, flags, input.sign_count, Some(&attested));
    let cdj = client_data_json(Ceremony::Create, input.challenge, input.origin, input.cross_origin, input.top_origin);
    let att = none_attestation_object(&auth_data);
    let id = b64url(&credential_id);
    Ok(RegistrationOutput {
        id: id.clone(),
        raw_id: id,
        kind: "public-key",
        response: serde_json::json!({
            "clientDataJSON": b64url(cdj.as_bytes()),
            "attestationObject": b64url(&att),
            "authenticatorData": b64url(&auth_data),
            "publicKey": b64url(&p256_spki_der(key.public_point())),
            "publicKeyAlgorithm": COSE_ALG_ES256,
            "transports": ["internal"],
        }),
        authenticator_attachment: "platform",
        client_extension_results: serde_json::json!({}),
    })
}

pub struct AssertionInput<'a> {
    pub rp_id: &'a str,
    pub origin: &'a str,
    pub challenge: &'a [u8],
    pub credential_id: &'a [u8],
    pub user_handle: Option<&'a [u8]>,
    pub user_verified: bool,
    pub user_present: bool,
    pub sign_count: u32,
    pub cross_origin: bool,
    pub top_origin: Option<&'a str>,
    /// Emit a DER-shaped signature that does not verify instead of a real one.
    pub malformed_signature: bool,
}

pub fn build_assertion(key: &P256Key, input: &AssertionInput) -> Result<RegistrationOutput, String> {
    let mut flags = 0;
    if input.user_present { flags |= FLAG_UP; }
    if input.user_verified { flags |= FLAG_UV; }
    let auth_data = authenticator_data(input.rp_id, flags, input.sign_count, None);
    let cdj = client_data_json(Ceremony::Get, input.challenge, input.origin, input.cross_origin, input.top_origin);
    let signature = if input.malformed_signature {
        malformed_der_signature()?
    } else {
        key.sign(&assertion_signed_data(&auth_data, cdj.as_bytes()))?
    };
    let id = b64url(input.credential_id);
    Ok(RegistrationOutput {
        id: id.clone(),
        raw_id: id,
        kind: "public-key",
        response: serde_json::json!({
            "clientDataJSON": b64url(cdj.as_bytes()),
            "authenticatorData": b64url(&auth_data),
            "signature": b64url(&signature),
            "userHandle": input.user_handle.map(b64url),
        }),
        authenticator_attachment: "platform",
        client_extension_results: serde_json::json!({}),
    })
}

/// Decode an attestation object into its format, statement and parsed authenticator data.
pub fn parse_attestation_object(bytes: &[u8]) -> Result<(String, ParsedAuthenticatorData, Vec<u8>), String> {
    let value = cbor_decode_exact(bytes)?;
    let fmt = value.get(&Cbor::text("fmt")).and_then(Cbor::as_text).ok_or("attestation object has no fmt")?.to_string();
    let auth_data = value.get(&Cbor::text("authData")).and_then(Cbor::as_bytes).ok_or("attestation object has no authData")?.to_vec();
    if value.get(&Cbor::text("attStmt")).is_none() {
        return Err("attestation object has no attStmt".into());
    }
    Ok((fmt, parse_authenticator_data(&auth_data)?, auth_data))
}

/// Standard base64 for CDP fields, which take plain base64.
pub fn b64std(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(v: Cbor) -> String {
        hex::encode(cbor_encode(&v))
    }

    #[test]
    fn cbor_encoding_matches_rfc_8949_appendix_a() {
        assert_eq!(enc(Cbor::Int(0)), "00");
        assert_eq!(enc(Cbor::Int(23)), "17");
        assert_eq!(enc(Cbor::Int(24)), "1818");
        assert_eq!(enc(Cbor::Int(100)), "1864");
        assert_eq!(enc(Cbor::Int(1000)), "1903e8");
        assert_eq!(enc(Cbor::Int(1_000_000)), "1a000f4240");
        assert_eq!(enc(Cbor::Int(1_000_000_000_000)), "1b000000e8d4a51000");
        assert_eq!(enc(Cbor::Int(-1)), "20");
        assert_eq!(enc(Cbor::Int(-100)), "3863");
        assert_eq!(enc(Cbor::Int(-1000)), "3903e7");
        assert_eq!(enc(Cbor::Bytes(vec![])), "40");
        assert_eq!(enc(Cbor::Bytes(vec![1, 2, 3, 4])), "4401020304");
        assert_eq!(enc(Cbor::text("")), "60");
        assert_eq!(enc(Cbor::text("a")), "6161");
        assert_eq!(enc(Cbor::text("IETF")), "6449455446");
        assert_eq!(enc(Cbor::Array(vec![])), "80");
        assert_eq!(enc(Cbor::Array(vec![Cbor::Int(1), Cbor::Int(2), Cbor::Int(3)])), "83010203");
        assert_eq!(enc(Cbor::Map(vec![])), "a0");
        assert_eq!(enc(Cbor::Map(vec![(Cbor::Int(1), Cbor::Int(2)), (Cbor::Int(3), Cbor::Int(4))])), "a201020304");
        assert_eq!(enc(Cbor::Bool(false)), "f4");
        assert_eq!(enc(Cbor::Bool(true)), "f5");
        assert_eq!(enc(Cbor::Null), "f6");
    }

    #[test]
    fn cbor_round_trips_and_refuses_hostile_input() {
        let v = Cbor::Map(vec![
            (Cbor::text("a"), Cbor::Array(vec![Cbor::Int(-7), Cbor::Bytes(vec![0; 40]), Cbor::Null])),
            (Cbor::Int(-3), Cbor::Bool(true)),
        ]);
        let bytes = cbor_encode(&v);
        assert_eq!(cbor_decode_exact(&bytes).unwrap(), v);
        // Indefinite length, tag, float, truncation, trailing bytes, duplicate key.
        assert!(cbor_decode(&[0x5f]).is_err());
        assert!(cbor_decode(&[0xc0, 0x00]).is_err());
        assert!(cbor_decode(&[0xf9, 0x3c, 0x00]).is_err());
        assert!(cbor_decode(&[0x44, 0x01]).is_err());
        assert!(cbor_decode_exact(&[0x00, 0x00]).is_err());
        assert!(cbor_decode(&[0xa2, 0x01, 0x02, 0x01, 0x03]).is_err());
        // A huge declared array length fails without allocating it.
        assert!(cbor_decode(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
        // Deep nesting is bounded.
        let deep = vec![0x81u8; 40];
        assert!(cbor_decode(&deep).is_err());
    }

    #[test]
    fn cose_key_has_canonical_ec2_layout() {
        let x = [0x11u8; 32];
        let y = [0x22u8; 32];
        let key = cose_ec2_p256_key(&x, &y);
        let expected = format!("a5010203262001215820{}225820{}", "11".repeat(32), "22".repeat(32));
        assert_eq!(hex::encode(&key), expected);
        assert_eq!(parse_cose_ec2_p256_key(&cbor_decode_exact(&key).unwrap()).unwrap(), (x, y));
    }

    #[test]
    fn authenticator_data_layout_and_flags() {
        let plain = authenticator_data("example.test", FLAG_UP | FLAG_UV, 0x01020304, None);
        assert_eq!(plain.len(), 37);
        assert_eq!(&plain[..32], Sha256::digest(b"example.test").as_slice());
        assert_eq!(plain[32], 0x05);
        assert_eq!(&plain[33..37], &[1, 2, 3, 4]);
        let parsed = parse_authenticator_data(&plain).unwrap();
        assert!(parsed.user_present && parsed.user_verified && !parsed.attested_credential_data);
        assert_eq!(parsed.sign_count, 0x01020304);

        let key = P256Key::generate().unwrap();
        let attested = AttestedCredential { aaguid: [7; 16], credential_id: vec![9; 20], cose_public_key: key.cose_public_key() };
        let full = authenticator_data("example.test", FLAG_UP, 0, Some(&attested));
        assert_eq!(full[32], FLAG_UP | FLAG_AT);
        assert_eq!(&full[37..53], &[7; 16]);
        assert_eq!(&full[53..55], &[0, 20]);
        assert_eq!(&full[55..75], &[9; 20]);
        let parsed = parse_authenticator_data(&full).unwrap();
        assert_eq!(parsed.credential_id.as_deref(), Some(&[9u8; 20][..]));
        assert_eq!(parsed.credential_public_key_xy, Some(key.xy()));
        assert!(parse_authenticator_data(&full[..60]).is_err());
        let mut trailing = full.clone();
        trailing.push(0);
        assert!(parse_authenticator_data(&trailing).is_err());
    }

    #[test]
    fn client_data_json_uses_the_specified_member_order() {
        let cdj = client_data_json(Ceremony::Get, b"\x01\x02\xff", "https://rp.example", false, None);
        assert_eq!(cdj, r#"{"type":"webauthn.get","challenge":"AQL_","origin":"https://rp.example","crossOrigin":false}"#);
        let parsed: serde_json::Value = serde_json::from_str(&cdj).unwrap();
        assert_eq!(parsed["type"], "webauthn.get");
        let cross = client_data_json(Ceremony::Create, b"x", "https://a.example", true, Some("https://top.example"));
        assert!(cross.ends_with(r#""crossOrigin":true,"topOrigin":"https://top.example"}"#));
        // Origins with quotes are escaped, not injected.
        assert!(serde_json::from_str::<serde_json::Value>(&client_data_json(Ceremony::Get, b"", "a\"b", false, None)).is_ok());
    }

    #[test]
    fn registration_and_assertion_verify_with_ring() {
        let key = P256Key::generate().unwrap();
        let reg = build_registration(&key, &RegistrationInput {
            rp_id: "localhost", origin: "http://localhost:3000", challenge: b"reg-challenge",
            user_verified: true, user_present: true, sign_count: 0, aaguid: [0; 16],
            cross_origin: false, top_origin: None,
        }).unwrap();
        let att = decode_b64_any(reg.response["attestationObject"].as_str().unwrap()).unwrap();
        let (fmt, auth, _) = parse_attestation_object(&att).unwrap();
        assert_eq!(fmt, "none");
        assert_eq!(auth.rp_id_hash, rp_id_hash("localhost"));
        assert!(auth.user_present && auth.user_verified && auth.attested_credential_data);
        let credential_id = auth.credential_id.clone().unwrap();
        assert_eq!(b64url(&credential_id), reg.id);
        let (x, y) = auth.credential_public_key_xy.unwrap();
        let mut point = vec![4u8];
        point.extend_from_slice(&x);
        point.extend_from_slice(&y);
        assert_eq!(point, key.public_point());
        let spki = decode_b64_any(reg.response["publicKey"].as_str().unwrap()).unwrap();
        assert_eq!(&spki[spki.len() - 65..], key.public_point());

        let assertion = build_assertion(&key, &AssertionInput {
            rp_id: "localhost", origin: "http://localhost:3000", challenge: b"login",
            credential_id: &credential_id, user_handle: Some(b"user-1"), user_verified: false,
            user_present: true, sign_count: 5, cross_origin: false, top_origin: None, malformed_signature: false,
        }).unwrap();
        let ad = decode_b64_any(assertion.response["authenticatorData"].as_str().unwrap()).unwrap();
        let cdj = decode_b64_any(assertion.response["clientDataJSON"].as_str().unwrap()).unwrap();
        let sig = decode_b64_any(assertion.response["signature"].as_str().unwrap()).unwrap();
        assert!(verify_es256(&point, &assertion_signed_data(&ad, &cdj), &sig));
        assert_eq!(parse_authenticator_data(&ad).unwrap().sign_count, 5);
        assert_eq!(assertion.response["userHandle"], b64url(b"user-1"));
        let client: serde_json::Value = serde_json::from_slice(&cdj).unwrap();
        assert_eq!(client["challenge"], b64url(b"login"));
        // Changing one byte breaks the signature.
        let mut tampered = cdj.clone();
        tampered[10] ^= 1;
        assert!(!verify_es256(&point, &assertion_signed_data(&ad, &tampered), &sig));
    }

    #[test]
    fn malformed_signature_is_der_shaped_but_does_not_verify() {
        let key = P256Key::generate().unwrap();
        for _ in 0..16 {
            let sig = malformed_der_signature().unwrap();
            let (r, s) = parse_der_signature(&sig).unwrap();
            assert_eq!((r.len(), s.len()), (32, 32));
            assert!(!verify_es256(key.public_point(), b"anything", &sig));
        }
        let good = key.sign(b"m").unwrap();
        assert!(parse_der_signature(&good).is_ok());
        assert!(parse_der_signature(b"\x30\x02\x02\x00").is_err());
    }

    #[test]
    fn keys_load_from_pem_base64_and_der() {
        let key = P256Key::generate().unwrap();
        let der = key.pkcs8().to_vec();
        let b64 = STANDARD.encode(&der);
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", b64);
        for input in [der.clone(), b64.clone().into_bytes(), b64url(&der).into_bytes(), pem.into_bytes()] {
            assert_eq!(P256Key::from_any(&input).unwrap().public_point(), key.public_point());
        }
        assert!(P256Key::from_any(b"-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----").is_err());
        assert!(P256Key::from_any(b"not a key").is_err());
    }
}
