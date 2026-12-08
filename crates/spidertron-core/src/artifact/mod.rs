//! Offline analysis of captured binary artifacts: images, archives and KeePass databases.
//!
//! Everything here works on bytes already in memory. Nothing is written to disk, nothing is
//! executed and nothing is fetched. Every structure read from the input (lengths, offsets,
//! entry counts, compression ratios, key-derivation costs) is checked against explicit limits
//! before it is trusted, so a hostile file produces a warning or an error instead of an
//! unbounded allocation, a loop or a hang.

pub mod archive;
pub mod exif;
pub mod image;
pub mod kdbx;
mod xml;

use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Bounds applied to one inspection or extraction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ArtifactLimits {
    /// Archive entries listed; more are counted but not described.
    pub max_entries: usize,
    /// Bytes decompressed in total while listing (gzip, tar inside gzip) or reading a database.
    pub max_decompressed_bytes: u64,
    /// Bytes one extracted entry may expand to.
    pub max_extract_bytes: u64,
    /// Declared uncompressed-to-compressed ratio above which an archive is reported as a
    /// likely decompression bomb.
    pub max_compression_ratio: f64,
    /// Largest Argon2 memory cost accepted when unlocking a KeePass database, in KiB.
    pub max_argon2_memory_kib: u64,
    /// Largest Argon2 iteration count accepted.
    pub max_argon2_iterations: u64,
    /// Largest Argon2 parallelism accepted.
    pub max_argon2_parallelism: u64,
    /// Largest AES-KDF round count accepted.
    pub max_aes_kdf_rounds: u64,
    /// Database entries listed.
    pub max_kdbx_entries: usize,
}

impl Default for ArtifactLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_decompressed_bytes: 256 * 1024 * 1024,
            max_extract_bytes: 64 * 1024 * 1024,
            max_compression_ratio: 200.0,
            max_argon2_memory_kib: 256 * 1024,
            max_argon2_iterations: 256,
            max_argon2_parallelism: 64,
            max_aes_kdf_rounds: 100_000_000,
            max_kdbx_entries: 10_000,
        }
    }
}

/// Credentials for a KeePass database. Neither value is ever copied into a report.
#[derive(Clone, Default)]
pub struct KdbxCredentials {
    pub password: Option<Vec<u8>>,
    pub key_file: Option<Vec<u8>>,
}

impl std::fmt::Debug for KdbxCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdbxCredentials")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("key_file", &self.key_file.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Debug, Clone, Default)]
pub struct InspectOptions {
    /// The file name the bytes came with, used only to compare the extension with the content.
    pub filename: Option<String>,
    /// The declared media type (for example a response's Content-Type), compared likewise.
    pub content_type: Option<String>,
    pub kdbx: Option<KdbxCredentials>,
    /// Include KeePass password values and notes in the report. Off by default.
    pub reveal_secrets: bool,
    pub limits: ArtifactLimits,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Detection {
    /// Short type name such as `png`, `zip` or `kdbx`.
    pub kind: &'static str,
    pub mime: &'static str,
    /// `image`, `archive`, `compressed`, `database`, `executable`, `document`, `text` or `binary`.
    pub family: &'static str,
    pub description: &'static str,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Hashes {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
}

/// A known file signature found after the start of the input, such as an archive appended
/// to an image.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct EmbeddedSignature {
    pub offset: u64,
    pub kind: &'static str,
    pub description: &'static str,
}

/// Bytes found after the end of a parsed structure.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TrailingData {
    pub offset: u64,
    pub length: u64,
    pub detected: Detection,
    /// The first bytes as hex.
    pub preview_hex: String,
    /// The first bytes with non-printable bytes shown as dots.
    pub preview_text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactReport {
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_content_type: Option<String>,
    pub detected: Detection,
    pub hashes: Hashes,
    pub entropy_bits_per_byte: f64,
    pub embedded_signatures: Vec<EmbeddedSignature>,
    pub embedded_signatures_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<image::ImageReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive: Option<archive::ArchiveReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kdbx: Option<kdbx::KdbxReport>,
    /// Names accepted by [`extract_entry`] for this input, besides archive entry names.
    pub extractable: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArtifactError {
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Limit(String),
    #[error("{0}")]
    Malformed(String),
    #[error("{0}")]
    Credentials(String),
}

/// One entry taken out of an archive (or a derived part of an image).
#[derive(Debug, Clone, Serialize)]
pub struct ExtractedEntry {
    pub name: String,
    pub size: u64,
    pub detected: Detection,
    /// Whether the archive's stored CRC-32 matched, when it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crc_ok: Option<bool>,
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

/// Inspect `bytes`. This never fails: problems become warnings in the report.
pub fn inspect(bytes: &[u8], options: &InspectOptions) -> ArtifactReport {
    let detected = sniff(bytes);
    let mut warnings = Vec::new();
    if let Some(note) = extension_mismatch(options.filename.as_deref(), &detected) {
        warnings.push(note);
    }
    if let Some(note) = content_type_mismatch(options.content_type.as_deref(), &detected) {
        warnings.push(note);
    }
    let (embedded_signatures, embedded_signatures_truncated) = find_embedded_signatures(bytes, 64);
    let mut report = ArtifactReport {
        size: bytes.len() as u64,
        filename: options.filename.clone(),
        declared_content_type: options.content_type.clone(),
        detected: detected.clone(),
        hashes: hashes(bytes),
        entropy_bits_per_byte: round3(entropy(bytes)),
        embedded_signatures,
        embedded_signatures_truncated,
        image: None,
        archive: None,
        kdbx: None,
        extractable: Vec::new(),
        warnings,
    };
    match detected.family {
        "image" => {
            let img = image::inspect_image(bytes, detected.kind);
            if img.trailing_data.is_some() {
                report.extractable.push("@trailing".into());
            }
            if img.thumbnails.iter().any(|t| t.offset.is_some()) {
                report.extractable.push("@thumbnail".into());
            }
            report.image = Some(img);
        }
        "archive" | "compressed" => {
            if let Some(arc) = archive::inspect_archive(bytes, detected.kind, &options.limits) {
                if arc.trailing_data.is_some() {
                    report.extractable.push("@trailing".into());
                }
                report.archive = Some(arc);
            }
        }
        "database" if detected.kind == "kdbx" || detected.kind == "kdb" => {
            report.kdbx = Some(kdbx::inspect_kdbx(bytes, options.kdbx.as_ref(), options.reveal_secrets, &options.limits));
        }
        _ => {}
    }
    report
}

/// Take one named entry out of an archive, or a derived part of an image: `@trailing` for the
/// bytes after the image or archive ends, `@thumbnail` for an embedded Exif thumbnail.
pub fn extract_entry(bytes: &[u8], name: &str, limits: &ArtifactLimits) -> Result<ExtractedEntry, ArtifactError> {
    let detected = sniff(bytes);
    let make = |name: &str, data: Vec<u8>, crc_ok: Option<bool>| ExtractedEntry {
        name: name.to_string(),
        size: data.len() as u64,
        detected: sniff(&data),
        crc_ok,
        bytes: data,
    };
    match name {
        "@trailing" => {
            let trailing = match detected.family {
                "image" => image::inspect_image(bytes, detected.kind).trailing_data,
                "archive" | "compressed" => archive::inspect_archive(bytes, detected.kind, limits).and_then(|a| a.trailing_data),
                _ => None,
            }
            .ok_or_else(|| ArtifactError::NotFound("there are no bytes after the end of this file's structure".into()))?;
            let start = trailing.offset as usize;
            let end = start.saturating_add(trailing.length as usize).min(bytes.len());
            check_extract_size((end - start) as u64, limits)?;
            Ok(make(name, bytes[start..end].to_vec(), None))
        }
        "@thumbnail" => {
            if detected.family != "image" {
                return Err(ArtifactError::NotFound("only images have embedded thumbnails".into()));
            }
            let img = image::inspect_image(bytes, detected.kind);
            let thumb = img
                .thumbnails
                .iter()
                .find(|t| t.offset.is_some())
                .ok_or_else(|| ArtifactError::NotFound("no embedded thumbnail lies within the file".into()))?;
            let start = thumb.offset.unwrap_or(0) as usize;
            let end = start.saturating_add(thumb.length as usize).min(bytes.len());
            check_extract_size((end - start) as u64, limits)?;
            Ok(make(name, bytes[start..end].to_vec(), None))
        }
        _ => {
            let (data, crc_ok) = archive::extract_archive_entry(bytes, detected.kind, name, limits)?;
            Ok(make(name, data, crc_ok))
        }
    }
}

pub(crate) fn check_extract_size(size: u64, limits: &ArtifactLimits) -> Result<(), ArtifactError> {
    if size > limits.max_extract_bytes {
        return Err(ArtifactError::Limit(format!(
            "the entry is {size} bytes; the extraction limit is {} bytes",
            limits.max_extract_bytes
        )));
    }
    Ok(())
}

/// Why an archive entry name would be unsafe to use as a path, or `None` when it is a plain
/// relative path. Archive listings flag these names; extraction to a directory refuses them.
pub fn unsafe_entry_name(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        return Some("empty name");
    }
    if name.contains('\0') {
        return Some("contains a NUL byte");
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return Some("absolute path");
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Some("drive-letter path");
    }
    if name.split(['/', '\\']).any(|part| part == "..") {
        return Some("parent-directory (..) component");
    }
    if name.chars().any(|c| c.is_control()) {
        return Some("contains control characters");
    }
    None
}

/// The relative path components of a safe entry name, for joining under an output directory.
/// Empty and `.` components are dropped.
pub fn safe_relative_components(name: &str) -> Result<Vec<String>, ArtifactError> {
    if let Some(reason) = unsafe_entry_name(name) {
        return Err(ArtifactError::Unsupported(format!("refusing to use entry name {name:?} as a path: {reason}")));
    }
    let parts: Vec<String> = name
        .split(['/', '\\'])
        .filter(|part| !part.is_empty() && *part != ".")
        .map(str::to_string)
        .collect();
    if parts.is_empty() {
        return Err(ArtifactError::Unsupported(format!("entry name {name:?} names no file")));
    }
    Ok(parts)
}

pub fn hashes(bytes: &[u8]) -> Hashes {
    Hashes {
        md5: hex::encode(md5::Md5::digest(bytes)),
        sha1: hex::encode(Sha1::digest(bytes)),
        sha256: hex::encode(Sha256::digest(bytes)),
    }
}

/// Shannon entropy in bits per byte (0 to 8).
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StringsOptions {
    /// Shortest run reported, in characters.
    pub min_len: usize,
    /// Most strings returned.
    pub max_strings: usize,
    /// Longest string returned, in characters; longer runs are cut.
    pub max_string_len: usize,
    /// Also look for UTF-16LE strings (common in Windows files and Exif XP tags).
    pub utf16le: bool,
}

impl Default for StringsOptions {
    fn default() -> Self {
        Self { min_len: 4, max_strings: 2_000, max_string_len: 1_024, utf16le: false }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FoundString {
    pub offset: u64,
    /// `ascii` or `utf16le`.
    pub encoding: &'static str,
    pub text: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct StringsReport {
    pub min_len: usize,
    pub strings: Vec<FoundString>,
    /// More strings exist than were returned.
    pub truncated: bool,
}

fn printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b) || b == b'\t'
}

/// Printable runs, like the `strings` tool. ASCII runs are found first, then UTF-16LE runs
/// when asked; the result is ordered by offset.
pub fn extract_strings(bytes: &[u8], options: &StringsOptions) -> StringsReport {
    let min_len = options.min_len.clamp(1, 4096);
    let max_strings = options.max_strings.clamp(1, 1_000_000);
    let max_len = options.max_string_len.clamp(min_len, 1 << 20);
    let mut found = Vec::new();
    let mut truncated = false;
    let push = |found: &mut Vec<FoundString>, offset: usize, encoding: &'static str, text: String| {
        if found.len() >= max_strings {
            return false;
        }
        let cut = text.chars().count() > max_len;
        let text = if cut { text.chars().take(max_len).collect() } else { text };
        found.push(FoundString { offset: offset as u64, encoding, text, truncated: cut });
        true
    };
    let mut start = None;
    for (i, &b) in bytes.iter().enumerate().chain(std::iter::once((bytes.len(), &0u8))) {
        if i < bytes.len() && printable(b) {
            start.get_or_insert(i);
            continue;
        }
        if let Some(s) = start.take() {
            if i - s >= min_len {
                let text = String::from_utf8_lossy(&bytes[s..i.min(s + max_len + 1)]).into_owned();
                if !push(&mut found, s, "ascii", text) {
                    truncated = true;
                    break;
                }
            }
        }
    }
    if options.utf16le && !truncated {
        'parity: for parity in 0..2usize {
            let mut run_start = None;
            let mut run_len = 0usize;
            let mut text = String::new();
            let mut i = parity;
            loop {
                let unit = (i + 1 < bytes.len()).then(|| (bytes[i], bytes[i + 1]));
                if let Some((lo, 0)) = unit.filter(|(lo, hi)| *hi == 0 && printable(*lo)) {
                    run_start.get_or_insert(i);
                    run_len += 1;
                    if text.len() <= max_len {
                        text.push(lo as char);
                    }
                } else {
                    if let Some(s) = run_start.take() {
                        if run_len >= min_len && !push(&mut found, s, "utf16le", std::mem::take(&mut text)) {
                            truncated = true;
                            break 'parity;
                        }
                    }
                    run_len = 0;
                    text.clear();
                }
                if unit.is_none() {
                    break;
                }
                i += 2;
            }
        }
        found.sort_by_key(|s| s.offset);
    }
    StringsReport { min_len, strings: found, truncated }
}

struct Signature {
    kind: &'static str,
    mime: &'static str,
    family: &'static str,
    description: &'static str,
    offset: usize,
    magic: &'static [u8],
    /// Search for this signature after the start of the input too.
    embedded: bool,
}

const SIGNATURES: &[Signature] = &[
    Signature { kind: "png", mime: "image/png", family: "image", description: "PNG image", offset: 0, magic: b"\x89PNG\r\n\x1a\n", embedded: true },
    Signature { kind: "jpeg", mime: "image/jpeg", family: "image", description: "JPEG image", offset: 0, magic: b"\xff\xd8\xff", embedded: false },
    Signature { kind: "gif", mime: "image/gif", family: "image", description: "GIF image", offset: 0, magic: b"GIF87a", embedded: true },
    Signature { kind: "gif", mime: "image/gif", family: "image", description: "GIF image", offset: 0, magic: b"GIF89a", embedded: true },
    Signature { kind: "tiff", mime: "image/tiff", family: "image", description: "TIFF image", offset: 0, magic: b"II*\0", embedded: false },
    Signature { kind: "tiff", mime: "image/tiff", family: "image", description: "TIFF image", offset: 0, magic: b"MM\0*", embedded: false },
    Signature { kind: "bmp", mime: "image/bmp", family: "image", description: "BMP image", offset: 0, magic: b"BM", embedded: false },
    Signature { kind: "ico", mime: "image/vnd.microsoft.icon", family: "image", description: "Windows icon", offset: 0, magic: b"\0\0\x01\0", embedded: false },
    Signature { kind: "kdbx", mime: "application/x-keepass2", family: "database", description: "KeePass 2.x database (KDBX)", offset: 0, magic: b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5", embedded: true },
    Signature { kind: "kdb", mime: "application/x-keepass", family: "database", description: "KeePass 1.x database (KDB)", offset: 0, magic: b"\x03\xd9\xa2\x9a\x65\xfb\x4b\xb5", embedded: true },
    Signature { kind: "sqlite", mime: "application/vnd.sqlite3", family: "database", description: "SQLite 3 database", offset: 0, magic: b"SQLite format 3\0", embedded: true },
    Signature { kind: "zip", mime: "application/zip", family: "archive", description: "ZIP archive", offset: 0, magic: b"PK\x03\x04", embedded: true },
    Signature { kind: "zip", mime: "application/zip", family: "archive", description: "ZIP archive (empty)", offset: 0, magic: b"PK\x05\x06", embedded: false },
    Signature { kind: "zip", mime: "application/zip", family: "archive", description: "ZIP archive (spanned)", offset: 0, magic: b"PK\x07\x08", embedded: false },
    Signature { kind: "gzip", mime: "application/gzip", family: "compressed", description: "gzip-compressed data", offset: 0, magic: b"\x1f\x8b\x08", embedded: false },
    Signature { kind: "bzip2", mime: "application/x-bzip2", family: "compressed", description: "bzip2-compressed data", offset: 0, magic: b"BZh", embedded: false },
    Signature { kind: "xz", mime: "application/x-xz", family: "compressed", description: "xz-compressed data", offset: 0, magic: b"\xfd7zXZ\0", embedded: true },
    Signature { kind: "zstd", mime: "application/zstd", family: "compressed", description: "Zstandard-compressed data", offset: 0, magic: b"\x28\xb5\x2f\xfd", embedded: false },
    Signature { kind: "7z", mime: "application/x-7z-compressed", family: "archive", description: "7-Zip archive", offset: 0, magic: b"7z\xbc\xaf\x27\x1c", embedded: true },
    Signature { kind: "rar", mime: "application/vnd.rar", family: "archive", description: "RAR archive", offset: 0, magic: b"Rar!\x1a\x07", embedded: true },
    Signature { kind: "pdf", mime: "application/pdf", family: "document", description: "PDF document", offset: 0, magic: b"%PDF-", embedded: true },
    Signature { kind: "elf", mime: "application/x-executable", family: "executable", description: "ELF executable or library", offset: 0, magic: b"\x7fELF", embedded: true },
    Signature { kind: "pe", mime: "application/vnd.microsoft.portable-executable", family: "executable", description: "DOS/Windows executable (MZ)", offset: 0, magic: b"MZ", embedded: false },
    Signature { kind: "macho", mime: "application/x-mach-binary", family: "executable", description: "Mach-O binary", offset: 0, magic: b"\xcf\xfa\xed\xfe", embedded: false },
    Signature { kind: "macho", mime: "application/x-mach-binary", family: "executable", description: "Mach-O binary", offset: 0, magic: b"\xce\xfa\xed\xfe", embedded: false },
    Signature { kind: "java-class", mime: "application/java-vm", family: "executable", description: "Java class file", offset: 0, magic: b"\xca\xfe\xba\xbe", embedded: false },
    Signature { kind: "wasm", mime: "application/wasm", family: "executable", description: "WebAssembly module", offset: 0, magic: b"\0asm", embedded: false },
    Signature { kind: "ogg", mime: "audio/ogg", family: "binary", description: "Ogg media", offset: 0, magic: b"OggS", embedded: false },
    Signature { kind: "mp3", mime: "audio/mpeg", family: "binary", description: "MP3 audio with ID3 tag", offset: 0, magic: b"ID3", embedded: false },
    Signature { kind: "pem", mime: "application/x-pem-file", family: "text", description: "PEM-encoded key or certificate", offset: 0, magic: b"-----BEGIN ", embedded: true },
];

/// Identify bytes by their content.
pub fn sniff(bytes: &[u8]) -> Detection {
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" {
        match &bytes[8..12] {
            b"WEBP" => return det("webp", "image/webp", "image", "WebP image"),
            b"WAVE" => return det("wav", "audio/wav", "binary", "WAVE audio"),
            b"AVI " => return det("avi", "video/x-msvideo", "binary", "AVI video"),
            _ => {}
        }
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return det("mp4", "video/mp4", "binary", "ISO media (MP4/MOV/HEIF family)");
    }
    for sig in SIGNATURES {
        if bytes.len() >= sig.offset + sig.magic.len() && &bytes[sig.offset..sig.offset + sig.magic.len()] == sig.magic {
            if sig.kind == "bmp" && !(bytes.len() >= 26 && bytes[6..10] == [0, 0, 0, 0]) {
                continue;
            }
            if sig.kind == "ico" && bytes.len() < 22 {
                continue;
            }
            if sig.kind == "bzip2" && !(bytes.len() >= 4 && (b'1'..=b'9').contains(&bytes[3])) {
                continue;
            }
            return det(sig.kind, sig.mime, sig.family, sig.description);
        }
    }
    if archive::looks_like_tar(bytes) {
        return det("tar", "application/x-tar", "archive", "tar archive");
    }
    if bytes.is_empty() {
        return det("empty", "application/octet-stream", "binary", "empty input");
    }
    let sample = &bytes[..bytes.len().min(8192)];
    let text_like = match std::str::from_utf8(sample) {
        Ok(_) => true,
        // A cut in the middle of a multi-byte character at the end of the sample.
        Err(e) => e.error_len().is_none() && e.valid_up_to() + 4 >= sample.len(),
    } && sample.iter().all(|&b| b >= 0x20 || matches!(b, b'\t' | b'\n' | b'\r' | 0x0c));
    if text_like {
        let trimmed = String::from_utf8_lossy(sample);
        let t = trimmed.trim_start_matches('\u{feff}').trim_start();
        let lower: String = t.chars().take(256).collect::<String>().to_ascii_lowercase();
        if lower.starts_with("<svg") || (lower.starts_with("<?xml") && lower.contains("<svg")) {
            return det("svg", "image/svg+xml", "text", "SVG image (XML text)");
        }
        if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
            return det("html", "text/html", "text", "HTML document");
        }
        if lower.starts_with("<?xml") {
            return det("xml", "application/xml", "text", "XML document");
        }
        if (t.starts_with('{') || t.starts_with('[')) && serde_json::from_slice::<serde_json::Value>(bytes).is_ok() {
            return det("json", "application/json", "text", "JSON document");
        }
        return det("text", "text/plain", "text", "UTF-8 text");
    }
    det("binary", "application/octet-stream", "binary", "unrecognized binary data")
}

fn det(kind: &'static str, mime: &'static str, family: &'static str, description: &'static str) -> Detection {
    Detection { kind, mime, family, description }
}

/// Known signatures after offset zero, at most `max` of them.
pub fn find_embedded_signatures(bytes: &[u8], max: usize) -> (Vec<EmbeddedSignature>, bool) {
    let mut out = Vec::new();
    let mut first = [false; 256];
    for sig in SIGNATURES.iter().filter(|s| s.embedded) {
        first[sig.magic[0] as usize] = true;
    }
    first[0xff] = true; // JPEG, checked with a stricter rule below
    first[0x1f] = true; // gzip, likewise
    for i in 1..bytes.len() {
        if !first[bytes[i] as usize] {
            continue;
        }
        let rest = &bytes[i..];
        let hit = SIGNATURES
            .iter()
            .filter(|s| s.embedded && s.offset == 0)
            .find(|s| rest.starts_with(s.magic))
            .map(|s| (s.kind, s.description))
            .or_else(|| {
                // A JPEG start of image followed by a JFIF/Exif/quantization marker.
                (rest.len() >= 4 && rest[..3] == [0xff, 0xd8, 0xff] && matches!(rest[3], 0xe0 | 0xe1 | 0xdb | 0xee))
                    .then_some(("jpeg", "JPEG image"))
            })
            .or_else(|| {
                // gzip with deflate, no reserved flag bits and a known OS byte.
                (rest.len() >= 10 && rest[..3] == [0x1f, 0x8b, 0x08] && rest[3] & 0xe0 == 0 && (rest[9] <= 13 || rest[9] == 255))
                    .then_some(("gzip", "gzip-compressed data"))
            });
        if let Some((kind, description)) = hit {
            if out.len() >= max {
                return (out, true);
            }
            out.push(EmbeddedSignature { offset: i as u64, kind, description });
        }
    }
    (out, false)
}

fn extension_mismatch(filename: Option<&str>, detected: &Detection) -> Option<String> {
    let name = filename?;
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    let expected: &[&str] = match ext.as_str() {
        "png" => &["png"],
        "jpg" | "jpeg" | "jpe" | "jfif" => &["jpeg"],
        "gif" => &["gif"],
        "webp" => &["webp"],
        "zip" | "jar" | "apk" | "docx" | "xlsx" | "pptx" | "odt" | "epub" => &["zip"],
        "gz" | "tgz" => &["gzip"],
        "tar" => &["tar"],
        "kdbx" => &["kdbx"],
        "kdb" => &["kdb"],
        "pdf" => &["pdf"],
        _ => return None,
    };
    if expected.contains(&detected.kind) {
        None
    } else {
        Some(format!("the name ends in .{ext} but the content is {} ({})", detected.kind, detected.description))
    }
}

fn content_type_mismatch(content_type: Option<&str>, detected: &Detection) -> Option<String> {
    let declared = content_type?.split(';').next()?.trim().to_ascii_lowercase();
    if declared.is_empty() || declared == "application/octet-stream" || detected.family == "text" || detected.kind == "binary" {
        return None;
    }
    let same = declared == detected.mime
        || (declared == "image/jpg" && detected.kind == "jpeg")
        || (declared.starts_with("image/") && detected.family == "image" && declared.ends_with(detected.kind))
        || (declared.contains("zip") && detected.kind == "zip")
        || (declared.contains("gzip") && detected.kind == "gzip");
    if same {
        None
    } else {
        Some(format!("declared as {declared} but the content is {} ({})", detected.kind, detected.mime))
    }
}

/// Hex and printable previews of the first bytes.
pub(crate) fn previews(bytes: &[u8]) -> (String, String) {
    let head = &bytes[..bytes.len().min(32)];
    let text = head.iter().map(|&b| if printable(b) { b as char } else { '.' }).collect();
    (hex::encode(head), text)
}

pub(crate) fn trailing(bytes: &[u8], offset: usize) -> Option<TrailingData> {
    if offset >= bytes.len() {
        return None;
    }
    let rest = &bytes[offset..];
    let (preview_hex, preview_text) = previews(rest);
    Some(TrailingData { offset: offset as u64, length: rest.len() as u64, detected: sniff(rest), preview_hex, preview_text })
}

/// Text from bytes that may not be UTF-8, cut to `max` characters.
pub(crate) fn bounded_text(bytes: &[u8], max: usize) -> (String, bool) {
    let text = match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(), // Latin-1
    };
    if text.chars().count() > max {
        (text.chars().take(max).collect(), true)
    } else {
        (text, false)
    }
}

/// Bounds-checked little- and big-endian reads.
pub(crate) fn u16_le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}
pub(crate) fn u32_le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
pub(crate) fn u64_le(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}
pub(crate) fn u16_be(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}
pub(crate) fn u32_be(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

#[cfg(test)]
mod tests;
