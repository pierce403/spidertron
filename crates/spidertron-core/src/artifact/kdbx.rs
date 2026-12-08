//! KeePass 2.x (KDBX 3.1 and 4.x) databases.
//!
//! Without credentials the outer header is described: cipher, compression and the key
//! derivation function with its cost parameters. With a password and/or key file the
//! database is decrypted in memory and its groups and entries are listed. Password values
//! (and notes and other protected fields) are left out unless the caller asks to reveal them.
//!
//! Key-derivation costs come from the file, so they are checked against the caller's limits
//! before any work is done: a hostile file cannot make the reader allocate gigabytes or spin
//! for hours.

use super::xml::{Event, Reader};
use super::{u16_le, u32_le, u64_le, ArtifactLimits, KdbxCredentials};
use aes::cipher::{BlockEncrypt, KeyInit};
use base64::Engine;
use flate2::read::GzDecoder;
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};
use std::io::Read;

const SIG1: u32 = 0x9AA2_D903;
const SIG2_KDBX: u32 = 0xB54B_FB67;
const SIG2_KDB: u32 = 0xB54B_FB65;

const CIPHER_AES256: [u8; 16] = hex16("31c1f2e6bf714350be5805216afc5aff");
const CIPHER_CHACHA20: [u8; 16] = hex16("d6038a2b8b6f4cb5a524339a31dbb59a");
const CIPHER_TWOFISH: [u8; 16] = hex16("ad68f29f576f4bb9a36ad47af965346c");
const KDF_AES_KDBX3: [u8; 16] = hex16("c9d9f39a628a4460bf740d08c18a4fea");
const KDF_AES_KDBX4: [u8; 16] = hex16("7c02bb8279a74ac0927d114a00648238");
const KDF_ARGON2D: [u8; 16] = hex16("ef636ddf8c29444b91f7a9a403e30a0c");
const KDF_ARGON2ID: [u8; 16] = hex16("9e298b1956db4773b23dfc3ec6f0a1e6");
const SALSA20_IV: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];

const MAX_XML_DEPTH: usize = 64;
const MASK: &str = "********";

const fn hex16(s: &str) -> [u8; 16] {
    let b = s.as_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("bad hex"),
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct KdfInfo {
    /// `AES-KDF`, `Argon2d`, `Argon2id` or the unknown UUID.
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rounds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_kib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iterations: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parallelism: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub salt_bytes: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct KdbxField {
    pub name: String,
    pub protected: bool,
    /// The value; protected values only when revealed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct KdbxEntry {
    /// Group names from the root, joined with `/`.
    pub group: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    pub title: String,
    pub username: String,
    pub url: String,
    pub password_present: bool,
    /// Only when revealed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    pub notes_present: bool,
    /// Only when revealed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Fields other than Title, UserName, Password, URL and Notes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub custom_fields: Vec<KdbxField>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tags: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    pub history_entries: u32,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct KdbxGroup {
    pub path: String,
    pub entries: u32,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct KdbxDatabase {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generator: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub groups: Vec<KdbxGroup>,
    pub entries: Vec<KdbxEntry>,
    pub entries_truncated: bool,
    /// Whether protected values were included.
    pub secrets_revealed: bool,
    pub attachment_count: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct KdbxReport {
    /// `KDBX 3.1`, `KDBX 4.0`, `KDBX 4.1` or `KeePass 1.x (KDB)`.
    pub format: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kdf: Option<KdfInfo>,
    /// The cipher protecting values inside the XML (KDBX 3.1 records it in the outer header).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inner_stream: Option<String>,
    pub header_bytes: usize,
    /// An unlock was attempted (credentials were supplied).
    pub unlock_attempted: bool,
    pub unlocked: bool,
    /// Why the database could not be read, when it could not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<KdbxDatabase>,
    pub warnings: Vec<String>,
}

#[derive(Default)]
struct Header {
    major: u16,
    minor: u16,
    cipher: Vec<u8>,
    compressed: bool,
    master_seed: Vec<u8>,
    transform_seed: Vec<u8>,
    transform_rounds: u64,
    iv: Vec<u8>,
    protected_stream_key: Vec<u8>,
    stream_start: Vec<u8>,
    inner_stream_id: u32,
    kdf: Option<Kdf>,
    end: usize,
}

#[derive(Clone)]
enum Kdf {
    Aes { seed: Vec<u8>, rounds: u64 },
    Argon2 { id: bool, salt: Vec<u8>, memory_bytes: u64, iterations: u64, parallelism: u64, version: u32, secret: Option<Vec<u8>> },
    Unknown(Vec<u8>),
}

fn uuid_text(u: &[u8]) -> String {
    let h = hex::encode(u);
    if h.len() == 32 {
        format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
    } else {
        h
    }
}

fn cipher_name(u: &[u8]) -> String {
    if u == CIPHER_AES256 {
        "AES-256-CBC".into()
    } else if u == CIPHER_CHACHA20 {
        "ChaCha20".into()
    } else if u == CIPHER_TWOFISH {
        "Twofish-CBC".into()
    } else {
        format!("unknown cipher {}", uuid_text(u))
    }
}

fn stream_name(id: u32) -> String {
    match id {
        0 => "none".into(),
        1 => "ArcFour".into(),
        2 => "Salsa20".into(),
        3 => "ChaCha20".into(),
        n => format!("unknown ({n})"),
    }
}

pub fn inspect_kdbx(bytes: &[u8], creds: Option<&KdbxCredentials>, reveal: bool, limits: &ArtifactLimits) -> KdbxReport {
    let mut report = KdbxReport::default();
    let (Some(sig1), Some(sig2)) = (u32_le(bytes, 0), u32_le(bytes, 4)) else {
        report.error = Some("the file is too short for a KeePass header".into());
        return report;
    };
    if sig1 != SIG1 {
        report.error = Some("not a KeePass database".into());
        return report;
    }
    if sig2 == SIG2_KDB {
        report.format = "KeePass 1.x (KDB)".into();
        report.version = "1".into();
        if let (Some(flags), Some(rounds)) = (u32_le(bytes, 8), u32_le(bytes, 120)) {
            report.cipher = Some(if flags & 8 != 0 { "Twofish".into() } else { "AES-256".into() });
            report.kdf = Some(KdfInfo { name: "AES-KDF".into(), rounds: Some(rounds as u64), salt_bytes: 32, ..Default::default() });
        }
        report.error = Some("KeePass 1.x databases are identified but not decrypted".into());
        return report;
    }
    if sig2 != SIG2_KDBX {
        report.error = Some(format!("unknown KeePass signature {sig2:08x}"));
        return report;
    }
    let header = match parse_header(bytes) {
        Ok(h) => h,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    report.version = format!("{}.{}", header.major, header.minor);
    report.format = format!("KDBX {}.{}", header.major, header.minor);
    report.header_bytes = header.end;
    report.cipher = Some(cipher_name(&header.cipher));
    report.compression = Some(if header.compressed { "gzip".into() } else { "none".into() });
    if header.major < 4 {
        report.inner_stream = Some(stream_name(header.inner_stream_id));
    }
    report.kdf = header.kdf.as_ref().map(kdf_info);

    let Some(creds) = creds.filter(|c| c.password.is_some() || c.key_file.is_some()) else {
        return report;
    };
    report.unlock_attempted = true;
    match unlock(bytes, &header, creds, reveal, limits, &mut report.warnings) {
        Ok((db, inner)) => {
            report.unlocked = true;
            if let Some(inner) = inner {
                report.inner_stream = Some(inner);
            }
            report.database = Some(db);
        }
        Err(e) => report.error = Some(e),
    }
    report
}

fn kdf_info(k: &Kdf) -> KdfInfo {
    match k {
        Kdf::Aes { seed, rounds } => KdfInfo { name: "AES-KDF".into(), rounds: Some(*rounds), salt_bytes: seed.len(), ..Default::default() },
        Kdf::Argon2 { id, salt, memory_bytes, iterations, parallelism, version, .. } => KdfInfo {
            name: if *id { "Argon2id".into() } else { "Argon2d".into() },
            memory_kib: Some(memory_bytes / 1024),
            iterations: Some(*iterations),
            parallelism: Some(*parallelism),
            version: Some(format!("0x{version:x}")),
            salt_bytes: salt.len(),
            ..Default::default()
        },
        Kdf::Unknown(u) => KdfInfo { name: format!("unknown KDF {}", uuid_text(u)), ..Default::default() },
    }
}

fn parse_header(b: &[u8]) -> Result<Header, String> {
    let version = u32_le(b, 8).ok_or("the header is truncated")?;
    let mut h = Header { minor: (version & 0xffff) as u16, major: (version >> 16) as u16, ..Default::default() };
    if h.major > 4 {
        return Err(format!("KDBX version {}.{} is newer than this reader supports", h.major, h.minor));
    }
    let wide = h.major >= 4;
    let mut p = 12;
    let mut transform_seed = None;
    loop {
        let id = *b.get(p).ok_or("the header is truncated")?;
        let (len, data_at) = if wide {
            (u32_le(b, p + 1).ok_or("the header is truncated")? as usize, p + 5)
        } else {
            (u16_le(b, p + 1).ok_or("the header is truncated")? as usize, p + 3)
        };
        let data = b.get(data_at..data_at.checked_add(len).ok_or("bad header length")?).ok_or("a header field runs past the end of the file")?;
        p = data_at + len;
        match id {
            0 => break,
            2 => h.cipher = data.to_vec(),
            3 => h.compressed = u32_le(data, 0).unwrap_or(0) == 1,
            4 => h.master_seed = data.to_vec(),
            5 => transform_seed = Some(data.to_vec()),
            6 => h.transform_rounds = u64_le(data, 0).ok_or("bad transform rounds field")?,
            7 => h.iv = data.to_vec(),
            8 => h.protected_stream_key = data.to_vec(),
            9 => h.stream_start = data.to_vec(),
            10 => h.inner_stream_id = u32_le(data, 0).unwrap_or(0),
            11 => h.kdf = Some(parse_kdf_parameters(data)?),
            _ => {}
        }
    }
    h.end = p;
    if !wide {
        h.transform_seed = transform_seed.clone().unwrap_or_default();
        h.kdf = Some(Kdf::Aes { seed: h.transform_seed.clone(), rounds: h.transform_rounds });
    }
    if h.cipher.len() != 16 {
        return Err("the header has no cipher".into());
    }
    if h.master_seed.len() != 32 {
        return Err("the header's master seed is not 32 bytes".into());
    }
    Ok(h)
}

/// The KDBX 4 variant dictionary holding the KDF parameters.
fn parse_kdf_parameters(d: &[u8]) -> Result<Kdf, String> {
    let version = u16_le(d, 0).ok_or("KDF parameters truncated")?;
    if version & 0xff00 != 0x0100 {
        return Err(format!("unsupported KDF parameter format 0x{version:04x}"));
    }
    let mut p = 2;
    let mut items: Vec<(String, u8, Vec<u8>)> = Vec::new();
    loop {
        let ty = *d.get(p).ok_or("KDF parameters truncated")?;
        if ty == 0 {
            break;
        }
        let klen = u32_le(d, p + 1).ok_or("KDF parameters truncated")? as usize;
        let key = d.get(p + 5..(p + 5).checked_add(klen).ok_or("bad length")?).ok_or("KDF parameters truncated")?;
        let vat = p + 5 + klen;
        let vlen = u32_le(d, vat).ok_or("KDF parameters truncated")? as usize;
        let value = d.get(vat + 4..(vat + 4).checked_add(vlen).ok_or("bad length")?).ok_or("KDF parameters truncated")?;
        items.push((String::from_utf8_lossy(key).into_owned(), ty, value.to_vec()));
        p = vat + 4 + vlen;
        if items.len() > 64 {
            return Err("too many KDF parameters".into());
        }
    }
    let get = |k: &str| items.iter().find(|(name, _, _)| name == k).map(|(_, _, v)| v.as_slice());
    let num = |k: &str| -> Option<u64> {
        let v = get(k)?;
        match v.len() {
            4 => u32_le(v, 0).map(u64::from),
            8 => u64_le(v, 0),
            _ => None,
        }
    };
    let uuid = get("$UUID").ok_or("the KDF parameters have no $UUID")?;
    if uuid == KDF_AES_KDBX3 || uuid == KDF_AES_KDBX4 {
        Ok(Kdf::Aes { seed: get("S").unwrap_or_default().to_vec(), rounds: num("R").ok_or("AES-KDF has no round count")? })
    } else if uuid == KDF_ARGON2D || uuid == KDF_ARGON2ID {
        Ok(Kdf::Argon2 {
            id: uuid == KDF_ARGON2ID,
            salt: get("S").unwrap_or_default().to_vec(),
            memory_bytes: num("M").ok_or("Argon2 has no memory parameter")?,
            iterations: num("I").ok_or("Argon2 has no iteration count")?,
            parallelism: num("P").ok_or("Argon2 has no parallelism")?,
            version: num("V").unwrap_or(0x13) as u32,
            secret: get("K").map(<[u8]>::to_vec),
        })
    } else {
        Ok(Kdf::Unknown(uuid.to_vec()))
    }
}

/// The 32-byte key contributed by a key file.
fn key_file_key(data: &[u8]) -> Result<[u8; 32], String> {
    let text = std::str::from_utf8(data).ok();
    if let Some(t) = text.filter(|t| t.contains("<KeyFile")) {
        let start = t.find("<Data").ok_or("the XML key file has no <Data> element")?;
        let open_end = t[start..].find('>').ok_or("malformed key file")? + start;
        let close = t[open_end..].find("</Data>").ok_or("malformed key file")? + open_end;
        let attrs = &t[start..open_end];
        let content: String = t[open_end + 1..close].chars().filter(|c| !c.is_whitespace()).collect();
        let v2 = t.contains("<Version>2.0</Version>") || attrs.contains("Hash=");
        let key = if v2 {
            hex::decode(&content).map_err(|_| "the key file's hex data is not valid".to_string())?
        } else {
            base64::engine::general_purpose::STANDARD.decode(&content).map_err(|_| "the key file's base64 data is not valid".to_string())?
        };
        if v2 {
            if let Some(h) = attrs.split("Hash=\"").nth(1).and_then(|r| r.split('"').next()) {
                let digest = Sha256::digest(&key);
                if !hex::encode(&digest[..4]).eq_ignore_ascii_case(h) {
                    return Err("the key file's data does not match its hash".into());
                }
            }
        }
        return key.try_into().map_err(|_| "the key file's key is not 32 bytes".to_string());
    }
    if data.len() == 32 {
        return Ok(data.try_into().unwrap());
    }
    if data.len() == 64 {
        if let Ok(k) = hex::decode(data) {
            return Ok(k.try_into().unwrap());
        }
    }
    Ok(Sha256::digest(data).into())
}

fn composite_key(creds: &KdbxCredentials) -> Result<[u8; 32], String> {
    let mut h = Sha256::new();
    if let Some(p) = &creds.password {
        h.update(Sha256::digest(p));
    }
    if let Some(k) = &creds.key_file {
        h.update(key_file_key(k)?);
    }
    Ok(h.finalize().into())
}

fn check_kdf_limits(kdf: &Kdf, limits: &ArtifactLimits) -> Result<(), String> {
    match kdf {
        Kdf::Aes { rounds, seed } => {
            if seed.len() != 32 {
                return Err("the AES-KDF seed is not 32 bytes".into());
            }
            if *rounds > limits.max_aes_kdf_rounds {
                return Err(format!(
                    "the database asks for {rounds} AES-KDF rounds, more than the limit of {}; refusing to derive the key",
                    limits.max_aes_kdf_rounds
                ));
            }
        }
        Kdf::Argon2 { memory_bytes, iterations, parallelism, salt, version, .. } => {
            let kib = memory_bytes / 1024;
            if kib > limits.max_argon2_memory_kib {
                return Err(format!(
                    "the database asks for {} MiB of Argon2 memory, more than the limit of {} MiB; refusing to derive the key",
                    kib / 1024,
                    limits.max_argon2_memory_kib / 1024
                ));
            }
            if *iterations > limits.max_argon2_iterations {
                return Err(format!(
                    "the database asks for {iterations} Argon2 iterations, more than the limit of {}; refusing to derive the key",
                    limits.max_argon2_iterations
                ));
            }
            if *parallelism == 0 || *parallelism > limits.max_argon2_parallelism {
                return Err(format!("the database's Argon2 parallelism {parallelism} is outside 1..={}", limits.max_argon2_parallelism));
            }
            if *iterations == 0 || kib < 8 * parallelism {
                return Err("the database's Argon2 parameters are invalid".into());
            }
            if salt.len() < 8 {
                return Err("the database's Argon2 salt is shorter than 8 bytes".into());
            }
            if *version != 0x10 && *version != 0x13 {
                return Err(format!("unsupported Argon2 version 0x{version:x}"));
            }
        }
        Kdf::Unknown(u) => return Err(format!("unsupported key derivation function {}", uuid_text(u))),
    }
    Ok(())
}

fn derive(kdf: &Kdf, composite: &[u8; 32], limits: &ArtifactLimits) -> Result<[u8; 32], String> {
    check_kdf_limits(kdf, limits)?;
    match kdf {
        Kdf::Aes { seed, rounds } => {
            let cipher = aes::Aes256::new_from_slice(seed).map_err(|_| "bad AES-KDF seed".to_string())?;
            let mut blocks = [aes::Block::clone_from_slice(&composite[..16]), aes::Block::clone_from_slice(&composite[16..])];
            for _ in 0..*rounds {
                cipher.encrypt_blocks(&mut blocks);
            }
            let mut h = Sha256::new();
            h.update(blocks[0]);
            h.update(blocks[1]);
            Ok(h.finalize().into())
        }
        Kdf::Argon2 { id, salt, memory_bytes, iterations, parallelism, version, secret } => {
            let params = argon2::Params::new((memory_bytes / 1024) as u32, *iterations as u32, *parallelism as u32, Some(32))
                .map_err(|e| format!("invalid Argon2 parameters: {e}"))?;
            let algorithm = if *id { argon2::Algorithm::Argon2id } else { argon2::Algorithm::Argon2d };
            let version = if *version == 0x10 { argon2::Version::V0x10 } else { argon2::Version::V0x13 };
            let hasher = match secret {
                Some(k) => argon2::Argon2::new_with_secret(k, algorithm, version, params).map_err(|e| format!("Argon2: {e}"))?,
                None => argon2::Argon2::new(algorithm, version, params),
            };
            let mut out = [0u8; 32];
            hasher.hash_password_into(composite, salt, &mut out).map_err(|e| format!("Argon2: {e}"))?;
            Ok(out)
        }
        Kdf::Unknown(_) => unreachable!("rejected by check_kdf_limits"),
    }
}

const WRONG_CREDENTIALS: &str = "wrong password or key file (the database could not be decrypted)";

fn decrypt_payload(cipher: &[u8], key: &[u8; 32], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    if cipher == CIPHER_AES256 {
        use cbc::cipher::block_padding::Pkcs7;
        use cbc::cipher::{BlockDecryptMut, KeyIvInit};
        if iv.len() != 16 || data.is_empty() || data.len() % 16 != 0 {
            return Err("the encrypted payload is malformed".into());
        }
        let dec = cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv).map_err(|_| "bad IV".to_string())?;
        dec.decrypt_padded_vec_mut::<Pkcs7>(data).map_err(|_| WRONG_CREDENTIALS.to_string())
    } else if cipher == CIPHER_CHACHA20 {
        use chacha20::cipher::{KeyIvInit, StreamCipher};
        if iv.len() != 12 {
            return Err("the ChaCha20 IV is not 12 bytes".into());
        }
        let mut out = data.to_vec();
        let mut c = chacha20::ChaCha20::new(key.into(), iv.into());
        c.apply_keystream(&mut out);
        Ok(out)
    } else {
        Err(format!("{} is not supported for decryption", cipher_name(cipher)))
    }
}

fn gunzip_bounded(data: &[u8], limit: u64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    GzDecoder::new(data).take(limit + 1).read_to_end(&mut out).map_err(|e| format!("the database payload does not decompress: {e}"))?;
    if out.len() as u64 > limit {
        return Err(format!("the database expands past the {limit}-byte limit"));
    }
    Ok(out)
}

enum InnerStream {
    None,
    Salsa(Box<salsa20::Salsa20>),
    ChaCha(Box<chacha20::ChaCha20>),
}

impl InnerStream {
    fn new(id: u32, key: &[u8]) -> Result<Self, String> {
        use chacha20::cipher::KeyIvInit;
        match id {
            0 => Ok(InnerStream::None),
            2 => {
                let k: [u8; 32] = Sha256::digest(key).into();
                Ok(InnerStream::Salsa(Box::new(salsa20::Salsa20::new(&k.into(), &SALSA20_IV.into()))))
            }
            3 => {
                let h: [u8; 64] = Sha512::digest(key).into();
                let k: [u8; 32] = h[..32].try_into().unwrap();
                let n: [u8; 12] = h[32..44].try_into().unwrap();
                Ok(InnerStream::ChaCha(Box::new(chacha20::ChaCha20::new(&k.into(), &n.into()))))
            }
            other => Err(format!("protected values use the unsupported {} stream", stream_name(other))),
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        use chacha20::cipher::StreamCipher;
        match self {
            InnerStream::None => {}
            InnerStream::Salsa(c) => c.apply_keystream(data),
            InnerStream::ChaCha(c) => c.apply_keystream(data),
        }
    }
}

type HmacSha256 = Hmac<Sha256>;

fn block_hmac_key(base: &[u8; 64], index: u64) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(index.to_le_bytes());
    h.update(base);
    h.finalize().into()
}

fn unlock(
    b: &[u8],
    h: &Header,
    creds: &KdbxCredentials,
    reveal: bool,
    limits: &ArtifactLimits,
    warnings: &mut Vec<String>,
) -> Result<(KdbxDatabase, Option<String>), String> {
    let kdf = h.kdf.as_ref().ok_or("the header has no key derivation parameters")?;
    check_kdf_limits(kdf, limits)?;
    let composite = composite_key(creds)?;
    let transformed = derive(kdf, &composite, limits)?;
    let mut seed_key = Sha256::new();
    seed_key.update(&h.master_seed);
    seed_key.update(transformed);
    let key: [u8; 32] = seed_key.finalize().into();

    if h.major < 4 {
        let plain = decrypt_payload(&h.cipher, &key, &h.iv, &b[h.end..])?;
        if h.stream_start.len() != 32 || plain.len() < 32 || plain[..32] != h.stream_start[..] {
            return Err(WRONG_CREDENTIALS.into());
        }
        // Hashed block stream.
        let mut p = 32;
        let mut payload = Vec::new();
        loop {
            let size = u32_le(&plain, p + 36).ok_or("the block stream is truncated")? as usize;
            let hash = plain.get(p + 4..p + 36).ok_or("the block stream is truncated")?;
            if size == 0 {
                break;
            }
            let data = plain.get(p + 40..(p + 40).checked_add(size).ok_or("bad block size")?).ok_or("a block runs past the end of the payload")?;
            if Sha256::digest(data).as_slice() != hash {
                return Err("a payload block fails its hash check (corrupt file)".into());
            }
            if payload.len() as u64 + size as u64 > limits.max_decompressed_bytes {
                return Err("the database payload exceeds the size limit".into());
            }
            payload.extend_from_slice(data);
            p += 40 + size;
        }
        let xml = if h.compressed { gunzip_bounded(&payload, limits.max_decompressed_bytes)? } else { payload };
        let mut stream = InnerStream::new(h.inner_stream_id, &h.protected_stream_key)?;
        let db = parse_database_xml(&xml, &mut stream, reveal, limits, warnings, 0)?;
        return Ok((db, None));
    }

    // KDBX 4: header checksum, header HMAC (which detects wrong credentials), HMAC blocks.
    let header = &b[..h.end];
    let stored_sha = b.get(h.end..h.end + 32).ok_or("the file ends after the header")?;
    let stored_mac = b.get(h.end + 32..h.end + 64).ok_or("the file ends after the header")?;
    if Sha256::digest(header).as_slice() != stored_sha {
        return Err("the header checksum does not match (corrupt file)".into());
    }
    let mut base = Sha512::new();
    base.update(&h.master_seed);
    base.update(transformed);
    base.update([1u8]);
    let hmac_base: [u8; 64] = base.finalize().into();
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&block_hmac_key(&hmac_base, u64::MAX)).map_err(|_| "HMAC key".to_string())?;
    mac.update(header);
    if mac.verify_slice(stored_mac).is_err() {
        return Err(WRONG_CREDENTIALS.into());
    }
    let mut p = h.end + 64;
    let mut index = 0u64;
    let mut encrypted = Vec::new();
    loop {
        let stored = b.get(p..p + 32).ok_or("the block stream is truncated")?;
        let size = u32_le(b, p + 32).ok_or("the block stream is truncated")? as usize;
        let data = b.get(p + 36..(p + 36).checked_add(size).ok_or("bad block size")?).ok_or("a block runs past the end of the file")?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&block_hmac_key(&hmac_base, index)).map_err(|_| "HMAC key".to_string())?;
        mac.update(&index.to_le_bytes());
        mac.update(&(size as u32).to_le_bytes());
        mac.update(data);
        if mac.verify_slice(stored).is_err() {
            return Err(format!("block {index} fails its HMAC check (corrupt or tampered file)"));
        }
        if size == 0 {
            break;
        }
        if encrypted.len() as u64 + size as u64 > limits.max_decompressed_bytes {
            return Err("the database payload exceeds the size limit".into());
        }
        encrypted.extend_from_slice(data);
        p += 36 + size;
        index += 1;
    }
    let plain = decrypt_payload(&h.cipher, &key, &h.iv, &encrypted)?;
    let inner = if h.compressed { gunzip_bounded(&plain, limits.max_decompressed_bytes)? } else { plain };
    // Inner header.
    let mut q = 0;
    let mut stream_id = 0u32;
    let mut stream_key = Vec::new();
    let mut binaries = 0usize;
    loop {
        let id = *inner.get(q).ok_or("the inner header is truncated")?;
        let len = u32_le(&inner, q + 1).ok_or("the inner header is truncated")? as usize;
        let data = inner.get(q + 5..(q + 5).checked_add(len).ok_or("bad inner header length")?).ok_or("the inner header is truncated")?;
        q += 5 + len;
        match id {
            0 => break,
            1 => stream_id = u32_le(data, 0).unwrap_or(0),
            2 => stream_key = data.to_vec(),
            3 => binaries += 1,
            _ => {}
        }
    }
    let mut stream = InnerStream::new(stream_id, &stream_key)?;
    let db = parse_database_xml(&inner[q..], &mut stream, reveal, limits, warnings, binaries)?;
    Ok((db, Some(stream_name(stream_id))))
}

#[derive(Default)]
struct EntryBuilder {
    entry: KdbxEntry,
    key: String,
    value: String,
    value_protected: bool,
    binary_key: String,
}

fn parse_database_xml(
    xml: &[u8],
    stream: &mut InnerStream,
    reveal: bool,
    limits: &ArtifactLimits,
    warnings: &mut Vec<String>,
    inner_binaries: usize,
) -> Result<KdbxDatabase, String> {
    let text = std::str::from_utf8(xml).map_err(|_| "the database XML is not UTF-8".to_string())?;
    let mut reader = Reader::new(text, MAX_XML_DEPTH);
    let mut db = KdbxDatabase { secrets_revealed: reveal, attachment_count: inner_binaries, ..Default::default() };
    let mut path: Vec<String> = Vec::new();
    let mut protected_stack: Vec<bool> = Vec::new();
    let mut text_buf = String::new();
    let mut groups: Vec<(String, usize)> = Vec::new(); // (name, index into db.groups)
    let mut current: Option<EntryBuilder> = None;
    let mut history_depth = 0usize;
    let mut meta_binaries = 0usize;
    while let Some(ev) = reader.next_event()? {
        match ev {
            Event::Start { name, attrs, .. } => {
                let protected = attrs.iter().any(|(k, v)| k == "Protected" && v.eq_ignore_ascii_case("true"));
                let parent = path.last().map(String::as_str);
                match (name.as_str(), parent) {
                    ("Group", _) if history_depth == 0 => {
                        groups.push((String::new(), usize::MAX));
                    }
                    ("History", Some("Entry")) => history_depth += 1,
                    ("Entry", Some("Group")) if history_depth == 0 => current = Some(EntryBuilder::default()),
                    ("Entry", Some("History")) => {
                        if let Some(c) = current.as_mut() {
                            c.entry.history_entries += 1;
                        }
                    }
                    ("Binary", Some("Binaries")) => meta_binaries += 1,
                    ("Value", Some("Binary")) if history_depth == 0 => {
                        if let (Some(c), true) = (current.as_mut(), attrs.iter().any(|(k, _)| k == "Ref")) {
                            let key = std::mem::take(&mut c.binary_key);
                            c.entry.attachments.push(key);
                        }
                    }
                    _ => {}
                }
                path.push(name);
                protected_stack.push(protected);
                text_buf.clear();
            }
            Event::Text(t) => {
                if text_buf.len() + t.len() <= 16 * 1024 * 1024 {
                    text_buf.push_str(&t);
                }
            }
            Event::End { name } => {
                let protected = protected_stack.pop().unwrap_or(false);
                path.pop();
                let mut value = std::mem::take(&mut text_buf);
                if protected && !value.trim().is_empty() {
                    // Always advance the keystream, in document order, even for values that
                    // are not reported; otherwise later values would decrypt wrongly.
                    let mut raw = base64::engine::general_purpose::STANDARD
                        .decode(value.trim())
                        .map_err(|_| "a protected value is not base64".to_string())?;
                    stream.apply(&mut raw);
                    value = String::from_utf8_lossy(&raw).into_owned();
                }
                let parent = path.last().map(String::as_str);
                let grandparent = path.len().checked_sub(2).and_then(|i| path.get(i)).map(String::as_str);
                match (name.as_str(), parent) {
                    ("Generator", Some("Meta")) => db.generator = Some(value),
                    ("DatabaseName", Some("Meta")) => db.name = Some(value).filter(|v| !v.is_empty()),
                    ("DatabaseDescription", Some("Meta")) => db.description = Some(value).filter(|v| !v.is_empty()),
                    ("Name", Some("Group")) if history_depth == 0 => {
                        if let Some(g) = groups.last_mut() {
                            g.0 = value;
                            let full = groups.iter().map(|g| g.0.as_str()).collect::<Vec<_>>().join("/");
                            db.groups.push(KdbxGroup { path: full, entries: 0 });
                            groups.last_mut().unwrap().1 = db.groups.len() - 1;
                        }
                    }
                    ("Group", _) if history_depth == 0 => {
                        groups.pop();
                    }
                    ("History", Some("Entry")) => history_depth = history_depth.saturating_sub(1),
                    ("UUID", Some("Entry")) if history_depth == 0 => {
                        if let Some(c) = current.as_mut() {
                            c.entry.uuid = base64::engine::general_purpose::STANDARD.decode(value.trim()).ok().map(|u| uuid_text(&u));
                        }
                    }
                    ("Tags", Some("Entry")) if history_depth == 0 => {
                        if let Some(c) = current.as_mut() {
                            c.entry.tags = value;
                        }
                    }
                    ("ExpiryTime", Some("Times")) if history_depth == 0 && grandparent == Some("Entry") => {
                        if let Some(c) = current.as_mut() {
                            c.entry.expires = Some(value);
                        }
                    }
                    ("Expires", Some("Times")) if history_depth == 0 && grandparent == Some("Entry") => {
                        if let Some(c) = current.as_mut() {
                            if !value.eq_ignore_ascii_case("true") {
                                c.entry.expires = None;
                            }
                        }
                    }
                    ("Key", Some("String")) if history_depth == 0 => {
                        if let Some(c) = current.as_mut() {
                            c.key = value;
                        }
                    }
                    ("Value", Some("String")) if history_depth == 0 => {
                        if let Some(c) = current.as_mut() {
                            c.value = value;
                            c.value_protected = protected;
                        }
                    }
                    ("String", Some("Entry")) if history_depth == 0 => {
                        if let Some(c) = current.as_mut() {
                            let key = std::mem::take(&mut c.key);
                            let val = std::mem::take(&mut c.value);
                            let prot = std::mem::replace(&mut c.value_protected, false);
                            let shown = |v: String| if prot && !reveal { MASK.to_string() } else { v };
                            match key.as_str() {
                                "Title" => c.entry.title = shown(val),
                                "UserName" => c.entry.username = shown(val),
                                "URL" => c.entry.url = shown(val),
                                "Password" => {
                                    c.entry.password_present = !val.is_empty();
                                    if reveal {
                                        c.entry.password = Some(val);
                                    }
                                }
                                "Notes" => {
                                    c.entry.notes_present = !val.is_empty();
                                    if reveal {
                                        c.entry.notes = Some(val);
                                    }
                                }
                                _ => c.entry.custom_fields.push(KdbxField {
                                    name: key,
                                    protected: prot,
                                    value: if prot && !reveal { None } else { Some(val) },
                                }),
                            }
                        }
                    }
                    ("Key", Some("Binary")) if history_depth == 0 => {
                        if let Some(c) = current.as_mut() {
                            c.binary_key = value;
                        }
                    }
                    ("Entry", Some("Group")) if history_depth == 0 => {
                        if let Some(mut c) = current.take() {
                            c.entry.group = groups.iter().map(|g| g.0.as_str()).collect::<Vec<_>>().join("/");
                            if let Some(idx) = groups.last().map(|g| g.1).filter(|i| *i != usize::MAX) {
                                db.groups[idx].entries += 1;
                            }
                            if db.entries.len() < limits.max_kdbx_entries {
                                db.entries.push(c.entry);
                            } else {
                                db.entries_truncated = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    if db.attachment_count == 0 {
        db.attachment_count = meta_binaries;
    }
    if db.entries_truncated {
        warnings.push(format!("only the first {} entries are listed", limits.max_kdbx_entries));
    }
    Ok(db)
}

#[cfg(test)]
pub(crate) mod build {
    //! A KDBX writer for tests, covering the variants the reader supports.

    use super::*;
    use flate2::write::GzEncoder;
    use std::io::Write;

    pub struct Spec {
        pub major: u16,
        pub chacha_outer: bool,
        pub argon2: Option<(u64, u64, u64)>, // memory bytes, iterations, parallelism
        pub aes_rounds: u64,
        pub compressed: bool,
        pub entries: Vec<(&'static str, &'static str, &'static str, &'static str, &'static str)>, // group, title, user, password, notes
    }

    fn xml(spec: &Spec, stream: &mut InnerStream) -> String {
        let mut protect = |s: &str| {
            let mut b = s.as_bytes().to_vec();
            stream.apply(&mut b);
            base64::engine::general_purpose::STANDARD.encode(b)
        };
        let mut out = String::from("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile><Meta><Generator>spidertron-test</Generator><DatabaseName>Synthetic &amp; Test</DatabaseName></Meta><Root><Group><Name>Root</Name>");
        let mut groups: Vec<&str> = spec.entries.iter().map(|e| e.0).collect();
        groups.dedup();
        for g in groups {
            out.push_str(&format!("<Group><Name>{g}</Name>"));
            for e in spec.entries.iter().filter(|e| e.0 == g) {
                out.push_str("<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>");
                out.push_str(&format!("<String><Key>Title</Key><Value>{}</Value></String>", e.1));
                out.push_str(&format!("<String><Key>UserName</Key><Value>{}</Value></String>", e.2));
                out.push_str(&format!("<String><Key>Password</Key><Value Protected=\"True\">{}</Value></String>", protect(e.3)));
                out.push_str(&format!("<String><Key>Notes</Key><Value>{}</Value></String>", e.4));
                out.push_str(&format!("<String><Key>PIN</Key><Value Protected=\"True\">{}</Value></String>", protect("4242")));
                // A history entry whose protected value must still advance the keystream.
                out.push_str(&format!(
                    "<History><Entry><String><Key>Password</Key><Value Protected=\"True\">{}</Value></String></Entry></History>",
                    protect("old-password")
                ));
                out.push_str("</Entry>");
            }
            out.push_str("</Group>");
        }
        out.push_str("</Group></Root></KeePassFile>");
        out
    }

    fn field3(out: &mut Vec<u8>, id: u8, data: &[u8]) {
        out.push(id);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(data);
    }
    fn field4(out: &mut Vec<u8>, id: u8, data: &[u8]) {
        out.push(id);
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
    }

    fn vd_item(out: &mut Vec<u8>, ty: u8, key: &str, value: &[u8]) {
        out.push(ty);
        out.extend_from_slice(&(key.len() as u32).to_le_bytes());
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value);
    }

    pub fn kdf_dictionary(argon2: Option<(u64, u64, u64)>, aes_rounds: u64) -> Vec<u8> {
        let mut d = vec![0x00, 0x01];
        match argon2 {
            Some((m, i, p)) => {
                vd_item(&mut d, 0x42, "$UUID", &KDF_ARGON2D);
                vd_item(&mut d, 0x42, "S", &[7u8; 32]);
                vd_item(&mut d, 0x05, "M", &m.to_le_bytes());
                vd_item(&mut d, 0x05, "I", &i.to_le_bytes());
                vd_item(&mut d, 0x04, "P", &(p as u32).to_le_bytes());
                vd_item(&mut d, 0x04, "V", &0x13u32.to_le_bytes());
            }
            None => {
                vd_item(&mut d, 0x42, "$UUID", &KDF_AES_KDBX3);
                vd_item(&mut d, 0x42, "S", &[9u8; 32]);
                vd_item(&mut d, 0x05, "R", &aes_rounds.to_le_bytes());
            }
        }
        d.push(0);
        d
    }

    pub fn write(spec: &Spec, password: &[u8]) -> Vec<u8> {
        let master_seed = [3u8; 32];
        let creds = KdbxCredentials { password: Some(password.to_vec()), key_file: None };
        let composite = composite_key(&creds).unwrap();
        let unlimited = ArtifactLimits { max_argon2_memory_kib: u64::MAX, max_argon2_iterations: u64::MAX, max_aes_kdf_rounds: u64::MAX, ..Default::default() };
        let cipher = if spec.chacha_outer { CIPHER_CHACHA20 } else { CIPHER_AES256 };
        let iv: Vec<u8> = if spec.chacha_outer { vec![5u8; 12] } else { vec![5u8; 16] };
        let mut out = Vec::new();
        out.extend_from_slice(&SIG1.to_le_bytes());
        out.extend_from_slice(&SIG2_KDBX.to_le_bytes());
        let compress = |data: &[u8]| -> Vec<u8> {
            if spec.compressed {
                let mut e = GzEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(data).unwrap();
                e.finish().unwrap()
            } else {
                data.to_vec()
            }
        };
        let encrypt = |key: &[u8; 32], data: &[u8]| -> Vec<u8> {
            if spec.chacha_outer {
                use chacha20::cipher::{KeyIvInit, StreamCipher};
                let mut out = data.to_vec();
                chacha20::ChaCha20::new(key.into(), iv.as_slice().into()).apply_keystream(&mut out);
                out
            } else {
                use cbc::cipher::block_padding::Pkcs7;
                use cbc::cipher::{BlockEncryptMut, KeyIvInit};
                cbc::Encryptor::<aes::Aes256>::new_from_slices(key, &iv).unwrap().encrypt_padded_vec_mut::<Pkcs7>(data)
            }
        };
        if spec.major == 3 {
            out.extend_from_slice(&((3u32 << 16) | 1).to_le_bytes());
            let transform_seed = [9u8; 32];
            let stream_key = [11u8; 32];
            let start = [13u8; 32];
            field3(&mut out, 2, &cipher);
            field3(&mut out, 3, &(spec.compressed as u32).to_le_bytes());
            field3(&mut out, 4, &master_seed);
            field3(&mut out, 5, &transform_seed);
            field3(&mut out, 6, &spec.aes_rounds.to_le_bytes());
            field3(&mut out, 7, &iv);
            field3(&mut out, 8, &stream_key);
            field3(&mut out, 9, &start);
            field3(&mut out, 10, &2u32.to_le_bytes());
            field3(&mut out, 0, b"\r\n\r\n");
            let transformed = derive(&Kdf::Aes { seed: transform_seed.to_vec(), rounds: spec.aes_rounds }, &composite, &unlimited).unwrap();
            let key: [u8; 32] = Sha256::new().chain_update(master_seed).chain_update(transformed).finalize().into();
            let mut stream = InnerStream::new(2, &stream_key).unwrap();
            let body = compress(xml(spec, &mut stream).as_bytes());
            let mut blocks = start.to_vec();
            blocks.extend_from_slice(&0u32.to_le_bytes());
            blocks.extend_from_slice(&Sha256::digest(&body));
            blocks.extend_from_slice(&(body.len() as u32).to_le_bytes());
            blocks.extend_from_slice(&body);
            blocks.extend_from_slice(&1u32.to_le_bytes());
            blocks.extend_from_slice(&[0u8; 32]);
            blocks.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&encrypt(&key, &blocks));
            return out;
        }
        out.extend_from_slice(&(4u32 << 16).to_le_bytes());
        field4(&mut out, 2, &cipher);
        field4(&mut out, 3, &(spec.compressed as u32).to_le_bytes());
        field4(&mut out, 4, &master_seed);
        field4(&mut out, 7, &iv);
        let dict = kdf_dictionary(spec.argon2, spec.aes_rounds);
        field4(&mut out, 11, &dict);
        field4(&mut out, 0, b"\r\n\r\n");
        let header_end = out.len();
        let kdf = parse_kdf_parameters(&dict).unwrap();
        let transformed = derive(&kdf, &composite, &unlimited).unwrap();
        let key: [u8; 32] = Sha256::new().chain_update(master_seed).chain_update(transformed).finalize().into();
        let hmac_base: [u8; 64] = Sha512::new().chain_update(master_seed).chain_update(transformed).chain_update([1u8]).finalize().into();
        let sha = Sha256::digest(&out[..header_end]);
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&block_hmac_key(&hmac_base, u64::MAX)).unwrap();
        mac.update(&out[..header_end]);
        let header_mac = mac.finalize().into_bytes();
        out.extend_from_slice(&sha);
        out.extend_from_slice(&header_mac);
        let stream_key = [17u8; 64];
        let mut inner = Vec::new();
        field4(&mut inner, 1, &3u32.to_le_bytes());
        field4(&mut inner, 2, &stream_key);
        field4(&mut inner, 0, &[]);
        let mut stream = InnerStream::new(3, &stream_key).unwrap();
        inner.extend_from_slice(xml(spec, &mut stream).as_bytes());
        let encrypted = encrypt(&key, &compress(&inner));
        for (index, chunk) in [encrypted.as_slice(), &[]].iter().enumerate() {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(&block_hmac_key(&hmac_base, index as u64)).unwrap();
            mac.update(&(index as u64).to_le_bytes());
            mac.update(&(chunk.len() as u32).to_le_bytes());
            mac.update(chunk);
            out.extend_from_slice(&mac.finalize().into_bytes());
            out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_aes_kdf_identifiers_are_accepted() {
        // KeePass writes c9d9f39a... for AES-KDF in KDBX 4; KeePassXC also knows 7c02bb82....
        for uuid in [KDF_AES_KDBX3, KDF_AES_KDBX4] {
            let mut d = build::kdf_dictionary(None, 6000);
            let at = d.windows(16).position(|w| w == KDF_AES_KDBX3).unwrap();
            d[at..at + 16].copy_from_slice(&uuid);
            assert!(matches!(parse_kdf_parameters(&d).unwrap(), Kdf::Aes { rounds: 6000, .. }));
        }
        assert!(parse_kdf_parameters(&[0x00, 0x02, 0]).is_err());
    }
}
