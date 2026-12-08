//! ZIP, tar, tar.gz and gzip files with entry names written exactly as given.
//!
//! Names may be absolute, contain `..`, backslashes, NUL or bytes that are not UTF-8; they
//! are flagged in the description but never changed (except that a directory entry gets a
//! trailing `/`, which is how both formats mark one). Symlink entries are written only when
//! an entry says `kind: symlink`. Modification times are chosen per entry or for the whole
//! archive, and default to 1980-01-01T00:00:00Z so the same spec builds the same bytes.
//!
//! ZIP output uses no ZIP64 and no data descriptors, so it is limited to 65,535 entries and
//! 4 GiB, far beyond the build size cap. A prefix (for example another format's magic bytes,
//! to make a polyglot) is written before the first local header and the central directory
//! offsets count it, as self-extracting archives do.

use super::{invalid, sha256_hex, BuildError, ByteValue, BytesInfo, DEFAULT_MAX_BUILD_BYTES};
use chrono::{DateTime, Datelike, Timelike, Utc};
use flate2::write::DeflateEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use std::io::Write;

/// 1980-01-01T00:00:00Z, the earliest time a ZIP entry can carry.
pub const DEFAULT_MTIME: i64 = 315_532_800;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    #[default]
    File,
    Dir,
    Symlink,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ZipMethod {
    #[default]
    Deflate,
    Stored,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArchiveFormat {
    #[default]
    #[serde(rename = "zip")]
    Zip,
    #[serde(rename = "tar")]
    Tar,
    #[serde(rename = "tar.gz")]
    TarGz,
    /// A single file compressed with gzip; the entry name goes in the gzip header.
    #[serde(rename = "gzip")]
    Gzip,
}

impl ArchiveFormat {
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "zip" => Some(ArchiveFormat::Zip),
            "tar" => Some(ArchiveFormat::Tar),
            "tar.gz" | "tgz" | "targz" => Some(ArchiveFormat::TarGz),
            "gzip" | "gz" => Some(ArchiveFormat::Gzip),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::Tar => "tar",
            ArchiveFormat::TarGz => "tar.gz",
            ArchiveFormat::Gzip => "gzip",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub name: Vec<u8>,
    pub kind: EntryKind,
    /// File content, or the link target of a symlink. Empty for a directory.
    pub data: Vec<u8>,
    /// Unix permission bits (the file type bits are added from `kind`).
    pub mode: Option<u32>,
    /// Seconds since the Unix epoch.
    pub mtime: Option<i64>,
    /// ZIP only.
    pub method: Option<ZipMethod>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveOptions {
    pub format: ArchiveFormat,
    pub default_method: ZipMethod,
    pub default_mtime: i64,
    /// ZIP only: bytes written before the archive.
    pub prefix: Vec<u8>,
    /// ZIP only: the archive comment.
    pub comment: Vec<u8>,
    pub max_bytes: usize,
}

impl Default for ArchiveOptions {
    fn default() -> Self {
        Self {
            format: ArchiveFormat::Zip,
            default_method: ZipMethod::Deflate,
            default_mtime: DEFAULT_MTIME,
            prefix: Vec::new(),
            comment: Vec::new(),
            max_bytes: DEFAULT_MAX_BUILD_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryLayout {
    pub index: usize,
    pub name: BytesInfo,
    pub kind: EntryKind,
    /// Uncompressed size (the link target length for a symlink).
    pub size: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compressed_size: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<ZipMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<BytesInfo>,
    /// The mode written, as octal text including the file type (for example `100644`).
    pub mode: String,
    pub mtime: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crc32: Option<String>,
    /// Offset of the entry's header in the output.
    pub offset: usize,
    /// Why an extractor that trusts names would write outside its directory, if it would.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsafe_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltArchive {
    #[serde(skip)]
    pub data: Vec<u8>,
    pub format: ArchiveFormat,
    pub length: usize,
    pub sha256: String,
    pub entries: Vec<EntryLayout>,
    pub warnings: Vec<String>,
}

fn unsafe_name(name: &[u8]) -> Option<String> {
    let mut why = Vec::new();
    if name.starts_with(b"/") || name.starts_with(b"\\") || (name.len() >= 2 && name[1] == b':' && name[0].is_ascii_alphabetic()) {
        why.push("absolute");
    }
    if name.split(|c| *c == b'/' || *c == b'\\').any(|s| s == b"..") {
        why.push("has a .. component");
    }
    if name.contains(&0) {
        why.push("contains NUL");
    }
    if name.iter().any(|c| *c < 0x20 && *c != 0) {
        why.push("contains control characters");
    }
    (!why.is_empty()).then(|| why.join(", "))
}

fn time_text(secs: i64) -> String {
    DateTime::<Utc>::from_timestamp(secs, 0).map(|t| t.to_rfc3339()).unwrap_or_else(|| secs.to_string())
}

/// DOS date and time for a ZIP header, clamped to 1980-2107 (with a warning).
fn dos_datetime(secs: i64, warnings: &mut Vec<String>, label: &str) -> (u16, u16) {
    let max = 4_354_819_198i64; // 2107-12-31T23:59:58Z
    let clamped = secs.clamp(DEFAULT_MTIME, max);
    if clamped != secs {
        warnings.push(format!("{label}: mtime {} is outside the ZIP date range (1980-2107); written as {}", time_text(secs), time_text(clamped)));
    }
    let t = DateTime::<Utc>::from_timestamp(clamped, 0).unwrap_or_default();
    if t.second() % 2 == 1 {
        warnings.push(format!("{label}: ZIP stores seconds in steps of 2; {} is written one second earlier", time_text(clamped)));
    }
    let date = (((t.year() - 1980) as u16) << 9) | ((t.month() as u16) << 5) | t.day() as u16;
    let time = ((t.hour() as u16) << 11) | ((t.minute() as u16) << 5) | (t.second() as u16 / 2);
    (date, time)
}

fn type_bits(kind: EntryKind) -> u32 {
    match kind {
        EntryKind::File => 0o100000,
        EntryKind::Dir => 0o040000,
        EntryKind::Symlink => 0o120000,
    }
}

fn default_mode(kind: EntryKind) -> u32 {
    match kind {
        EntryKind::File => 0o644,
        EntryKind::Dir => 0o755,
        EntryKind::Symlink => 0o777,
    }
}

fn entry_name(e: &ArchiveEntry, warnings: &mut Vec<String>, label: &str) -> Vec<u8> {
    let mut name = e.name.clone();
    if e.kind == EntryKind::Dir && !name.ends_with(b"/") {
        name.push(b'/');
        warnings.push(format!("{label}: a directory entry name needs a trailing /; one was added"));
    }
    name
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    let _ = enc.write_all(data);
    enc.finish().unwrap_or_default()
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    crc.sum()
}

fn le16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn le32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn build_zip(entries: &[ArchiveEntry], options: &ArchiveOptions, warnings: &mut Vec<String>) -> Result<(Vec<u8>, Vec<EntryLayout>), BuildError> {
    if entries.len() > 0xFFFF {
        return Err(invalid("a ZIP without ZIP64 holds at most 65,535 entries"));
    }
    if options.comment.len() > 0xFFFF {
        return Err(invalid("the ZIP comment is longer than 65,535 bytes"));
    }
    let mut out = options.prefix.clone();
    let mut central = Vec::new();
    let mut layout = Vec::new();
    for (index, e) in entries.iter().enumerate() {
        let label = format!("entry {}", index + 1);
        let name = entry_name(e, warnings, &label);
        if name.len() > 0xFFFF {
            return Err(invalid(format!("{label}: name is longer than 65,535 bytes")));
        }
        let content: &[u8] = if e.kind == EntryKind::Dir { &[] } else { &e.data };
        let method = match e.kind {
            EntryKind::File => e.method.unwrap_or(options.default_method),
            // Readers expect a link target and an empty directory to be stored.
            _ => ZipMethod::Stored,
        };
        let stored = match method {
            ZipMethod::Stored => content.to_vec(),
            ZipMethod::Deflate => deflate(content),
        };
        let crc = crc32(content);
        let mtime = e.mtime.unwrap_or(options.default_mtime);
        let (date, time) = dos_datetime(mtime, warnings, &label);
        let mode = type_bits(e.kind) | e.mode.unwrap_or_else(|| default_mode(e.kind));
        // Bit 11: the name is UTF-8. Set only for valid non-ASCII UTF-8; other bytes are
        // left for the reader to interpret (as CP437, by the specification).
        let utf8_flag: u16 = if !name.is_ascii() && std::str::from_utf8(&name).is_ok() { 0x0800 } else { 0 };
        let (method_id, needed) = match method {
            ZipMethod::Stored => (0u16, 10u16),
            ZipMethod::Deflate => (8u16, 20u16),
        };
        let offset = out.len();
        if offset > u32::MAX as usize || stored.len() > u32::MAX as usize {
            return Err(invalid("the ZIP would need ZIP64"));
        }
        out.extend_from_slice(b"PK\x03\x04");
        le16(&mut out, needed);
        le16(&mut out, utf8_flag);
        le16(&mut out, method_id);
        le16(&mut out, time);
        le16(&mut out, date);
        le32(&mut out, crc);
        le32(&mut out, stored.len() as u32);
        le32(&mut out, content.len() as u32);
        le16(&mut out, name.len() as u16);
        le16(&mut out, 0);
        out.extend_from_slice(&name);
        out.extend_from_slice(&stored);
        if out.len() > options.max_bytes {
            return Err(BuildError::TooLarge(options.max_bytes));
        }

        central.extend_from_slice(b"PK\x01\x02");
        le16(&mut central, (3 << 8) | 30); // made by Unix, spec 3.0, so the mode is honoured
        le16(&mut central, needed);
        le16(&mut central, utf8_flag);
        le16(&mut central, method_id);
        le16(&mut central, time);
        le16(&mut central, date);
        le32(&mut central, crc);
        le32(&mut central, stored.len() as u32);
        le32(&mut central, content.len() as u32);
        le16(&mut central, name.len() as u16);
        le16(&mut central, 0); // extra
        le16(&mut central, 0); // comment
        le16(&mut central, 0); // disk
        le16(&mut central, 0); // internal attributes
        le32(&mut central, (mode << 16) | if e.kind == EntryKind::Dir { 0x10 } else { 0 });
        le32(&mut central, offset as u32);
        central.extend_from_slice(&name);

        layout.push(EntryLayout {
            index,
            name: BytesInfo::of(&name),
            kind: e.kind,
            size: content.len(),
            compressed_size: Some(stored.len()),
            method: Some(method),
            link_target: (e.kind == EntryKind::Symlink).then(|| BytesInfo::of(content)),
            mode: format!("{mode:o}"),
            mtime: time_text(mtime),
            crc32: Some(format!("{crc:08x}")),
            offset,
            unsafe_name: unsafe_name(&name),
        });
    }
    let cd_offset = out.len();
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    le16(&mut out, 0);
    le16(&mut out, 0);
    le16(&mut out, entries.len() as u16);
    le16(&mut out, entries.len() as u16);
    le32(&mut out, central.len() as u32);
    le32(&mut out, cd_offset as u32);
    le16(&mut out, options.comment.len() as u16);
    out.extend_from_slice(&options.comment);
    if out.len() > options.max_bytes {
        return Err(BuildError::TooLarge(options.max_bytes));
    }
    Ok((out, layout))
}

fn octal_field(field: &mut [u8], value: u64) -> bool {
    let width = field.len() - 1;
    let text = format!("{value:0width$o}");
    if text.len() > width {
        return false;
    }
    field[..width].copy_from_slice(text.as_bytes());
    field[width] = 0;
    true
}

fn tar_header(name: &[u8], typeflag: u8, size: u64, mode: u32, mtime: i64, link: &[u8]) -> Result<[u8; 512], BuildError> {
    let mut h = [0u8; 512];
    let n = name.len().min(100);
    h[..n].copy_from_slice(&name[..n]);
    octal_field(&mut h[100..108], u64::from(mode & 0o7777));
    octal_field(&mut h[108..116], 0);
    octal_field(&mut h[116..124], 0);
    if !octal_field(&mut h[124..136], size) {
        return Err(invalid("a tar entry is larger than 8 GiB"));
    }
    octal_field(&mut h[136..148], mtime.max(0) as u64);
    h[156] = typeflag;
    let l = link.len().min(100);
    h[157..157 + l].copy_from_slice(&link[..l]);
    // GNU magic, so readers accept the ././@LongLink records used for long names.
    h[257..265].copy_from_slice(b"ustar  \0");
    h[265..269].copy_from_slice(b"root");
    h[297..301].copy_from_slice(b"root");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    let text = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(text.as_bytes());
    Ok(h)
}

fn pad512(out: &mut Vec<u8>) {
    let rem = out.len() % 512;
    if rem != 0 {
        out.resize(out.len() + 512 - rem, 0);
    }
}

fn long_link(out: &mut Vec<u8>, typeflag: u8, value: &[u8], mtime: i64) -> Result<(), BuildError> {
    let mut data = value.to_vec();
    data.push(0);
    out.extend_from_slice(&tar_header(b"././@LongLink", typeflag, data.len() as u64, 0o644, mtime, b"")?);
    out.extend_from_slice(&data);
    pad512(out);
    Ok(())
}

fn build_tar(entries: &[ArchiveEntry], options: &ArchiveOptions, warnings: &mut Vec<String>) -> Result<(Vec<u8>, Vec<EntryLayout>), BuildError> {
    let mut out = Vec::new();
    let mut layout = Vec::new();
    for (index, e) in entries.iter().enumerate() {
        let label = format!("entry {}", index + 1);
        let name = entry_name(e, warnings, &label);
        if e.method.is_some() {
            warnings.push(format!("{label}: the method applies to ZIP only and was ignored"));
        }
        let mtime = e.mtime.unwrap_or(options.default_mtime);
        if mtime < 0 {
            warnings.push(format!("{label}: tar cannot hold a time before 1970; written as 1970-01-01"));
        }
        if name.contains(&0) {
            warnings.push(format!("{label}: tar readers stop a name at NUL"));
        }
        let mode = e.mode.unwrap_or_else(|| default_mode(e.kind));
        let offset = out.len();
        let (typeflag, size, link): (u8, usize, &[u8]) = match e.kind {
            EntryKind::File => (b'0', e.data.len(), b""),
            EntryKind::Dir => (b'5', 0, b""),
            EntryKind::Symlink => (b'2', 0, &e.data),
        };
        if name.len() > 100 {
            long_link(&mut out, b'L', &name, mtime)?;
        }
        if link.len() > 100 {
            long_link(&mut out, b'K', link, mtime)?;
        }
        out.extend_from_slice(&tar_header(&name, typeflag, size as u64, mode, mtime, link)?);
        if e.kind == EntryKind::File {
            out.extend_from_slice(&e.data);
            pad512(&mut out);
        }
        if out.len() > options.max_bytes {
            return Err(BuildError::TooLarge(options.max_bytes));
        }
        layout.push(EntryLayout {
            index,
            name: BytesInfo::of(&name),
            kind: e.kind,
            size: if e.kind == EntryKind::Symlink { link.len() } else { size },
            compressed_size: None,
            method: None,
            link_target: (e.kind == EntryKind::Symlink).then(|| BytesInfo::of(link)),
            mode: format!("{:o}", type_bits(e.kind) | (mode & 0o7777)),
            mtime: time_text(mtime.max(0)),
            crc32: None,
            offset,
            unsafe_name: unsafe_name(&name),
        });
    }
    out.extend_from_slice(&[0u8; 1024]);
    Ok((out, layout))
}

/// A gzip member (RFC 1952) with an optional original file name and the given mtime.
pub fn gzip_bytes(data: &[u8], name: Option<&[u8]>, mtime: i64) -> Result<Vec<u8>, BuildError> {
    if name.is_some_and(|n| n.contains(&0)) {
        return Err(invalid("a gzip file name cannot contain NUL"));
    }
    let mut out = vec![0x1f, 0x8b, 8, if name.is_some() { 0x08 } else { 0 }];
    le32(&mut out, mtime.clamp(0, u32::MAX as i64) as u32);
    out.push(0); // extra flags
    out.push(3); // OS: Unix
    if let Some(n) = name {
        out.extend_from_slice(n);
        out.push(0);
    }
    out.extend_from_slice(&deflate(data));
    le32(&mut out, crc32(data));
    le32(&mut out, data.len() as u32);
    Ok(out)
}

/// Build an archive.
pub fn build_archive(entries: &[ArchiveEntry], options: &ArchiveOptions) -> Result<BuiltArchive, BuildError> {
    let input: usize = entries.iter().map(|e| e.data.len() + e.name.len() + 1024).sum::<usize>() + options.prefix.len();
    if input > options.max_bytes {
        return Err(BuildError::TooLarge(options.max_bytes));
    }
    let mut warnings = Vec::new();
    if options.format != ArchiveFormat::Zip && (!options.prefix.is_empty() || !options.comment.is_empty()) {
        return Err(invalid("prefix and comment apply to ZIP only"));
    }
    let (data, entries_layout) = match options.format {
        ArchiveFormat::Zip => build_zip(entries, options, &mut warnings)?,
        ArchiveFormat::Tar => build_tar(entries, options, &mut warnings)?,
        ArchiveFormat::TarGz => {
            let (tar, layout) = build_tar(entries, options, &mut warnings)?;
            (gzip_bytes(&tar, None, options.default_mtime)?, layout)
        }
        ArchiveFormat::Gzip => {
            let [e] = entries else {
                return Err(invalid("gzip holds exactly one file entry"));
            };
            if e.kind != EntryKind::File {
                return Err(invalid("gzip holds a file, not a directory or symlink"));
            }
            let mtime = e.mtime.unwrap_or(options.default_mtime);
            let name = (!e.name.is_empty()).then_some(e.name.as_slice());
            let data = gzip_bytes(&e.data, name, mtime)?;
            let layout = EntryLayout {
                index: 0,
                name: BytesInfo::of(&e.name),
                kind: EntryKind::File,
                size: e.data.len(),
                compressed_size: Some(data.len()),
                method: None,
                link_target: None,
                mode: format!("{:o}", 0o100000 | e.mode.unwrap_or(0o644)),
                mtime: time_text(mtime.clamp(0, u32::MAX as i64)),
                crc32: Some(format!("{:08x}", crc32(&e.data))),
                offset: 0,
                unsafe_name: unsafe_name(&e.name),
            };
            (data, vec![layout])
        }
    };
    if data.len() > options.max_bytes {
        return Err(BuildError::TooLarge(options.max_bytes));
    }
    for l in &entries_layout {
        if let Some(why) = &l.unsafe_name {
            warnings.push(format!("entry {} name {:?} is {why}", l.index + 1, l.name.text));
        }
        if l.kind == EntryKind::Symlink {
            warnings.push(format!("entry {} is a symlink to {:?}", l.index + 1, l.link_target.as_ref().map(|t| t.text.as_str()).unwrap_or("")));
        }
    }
    Ok(BuiltArchive { length: data.len(), sha256: sha256_hex(&data), data, format: options.format, entries: entries_layout, warnings })
}

/// A time given as seconds since the epoch or RFC 3339 text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TimeValue {
    Seconds(i64),
    Text(String),
}

impl TimeValue {
    pub fn seconds(&self) -> Result<i64, BuildError> {
        match self {
            TimeValue::Seconds(s) => Ok(*s),
            TimeValue::Text(t) => parse_time(t),
        }
    }
}

/// Seconds since the epoch, or RFC 3339 / `YYYY-MM-DD[THH:MM:SS]` (UTC).
pub fn parse_time(text: &str) -> Result<i64, BuildError> {
    let t = text.trim();
    if let Ok(s) = t.parse::<i64>() {
        return Ok(s);
    }
    if let Ok(d) = DateTime::parse_from_rfc3339(t) {
        return Ok(d.timestamp());
    }
    if let Ok(d) = chrono::NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S") {
        return Ok(d.and_utc().timestamp());
    }
    if let Ok(d) = chrono::NaiveDate::parse_from_str(t, "%Y-%m-%d") {
        return Ok(d.and_hms_opt(0, 0, 0).map(|d| d.and_utc().timestamp()).unwrap_or(0));
    }
    Err(invalid(format!("not a time: {t:?} (use seconds since 1970 or 2024-01-31T12:00:00Z)")))
}

/// Unix permission bits given as octal text (`"0644"`, `"755"`) or a number (decimal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ModeValue {
    Number(u32),
    Octal(String),
}

impl ModeValue {
    pub fn bits(&self) -> Result<u32, BuildError> {
        let bits = match self {
            ModeValue::Number(n) => *n,
            ModeValue::Octal(t) => parse_mode(t)?,
        };
        if bits > 0o7777 {
            return Err(invalid(format!("mode {bits:o} has bits beyond 7777")));
        }
        Ok(bits)
    }
}

pub fn parse_mode(text: &str) -> Result<u32, BuildError> {
    let t = text.trim();
    let digits = t.strip_prefix("0o").unwrap_or(t);
    u32::from_str_radix(digits, 8).map_err(|_| invalid(format!("mode must be octal, like 0644: {t:?}")))
}

/// JSON form of an archive build.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveSpec {
    #[serde(default)]
    pub format: Option<ArchiveFormat>,
    #[serde(default)]
    pub entries: Vec<ArchiveEntrySpec>,
    /// Default method for file entries (ZIP).
    #[serde(default)]
    pub method: Option<ZipMethod>,
    /// Default mtime for every entry.
    #[serde(default)]
    pub mtime: Option<TimeValue>,
    #[serde(default)]
    pub prefix: Option<ByteValue>,
    #[serde(default)]
    pub comment: Option<ByteValue>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveEntrySpec {
    pub name: ByteValue,
    #[serde(default)]
    pub kind: EntryKind,
    /// File content.
    #[serde(default)]
    pub data: Option<ByteValue>,
    /// Link target; required for (and only allowed on) a symlink.
    #[serde(default)]
    pub target: Option<ByteValue>,
    #[serde(default)]
    pub mode: Option<ModeValue>,
    #[serde(default)]
    pub mtime: Option<TimeValue>,
    #[serde(default)]
    pub method: Option<ZipMethod>,
}

impl ArchiveSpec {
    pub fn resolve(&self, max_bytes: usize) -> Result<(Vec<ArchiveEntry>, ArchiveOptions), BuildError> {
        let mut entries = Vec::with_capacity(self.entries.len());
        for (i, e) in self.entries.iter().enumerate() {
            let n = i + 1;
            let name = e.name.to_bytes(&format!("entry {n} name"))?;
            if name.is_empty() {
                return Err(invalid(format!("entry {n} has an empty name")));
            }
            let data = match (e.kind, &e.data, &e.target) {
                (EntryKind::Symlink, None, Some(t)) => t.to_bytes(&format!("entry {n} target"))?,
                (EntryKind::Symlink, _, _) => return Err(invalid(format!("entry {n}: a symlink needs a target and no data"))),
                (_, _, Some(_)) => return Err(invalid(format!("entry {n}: only a symlink has a target"))),
                (EntryKind::Dir, Some(_), _) => return Err(invalid(format!("entry {n}: a directory has no data"))),
                (_, d, None) => d.as_ref().map(|d| d.to_bytes(&format!("entry {n} data"))).transpose()?.unwrap_or_default(),
            };
            entries.push(ArchiveEntry {
                name,
                kind: e.kind,
                data,
                mode: e.mode.as_ref().map(ModeValue::bits).transpose()?,
                mtime: e.mtime.as_ref().map(TimeValue::seconds).transpose()?,
                method: e.method,
            });
        }
        let options = ArchiveOptions {
            format: self.format.unwrap_or_default(),
            default_method: self.method.unwrap_or_default(),
            default_mtime: self.mtime.as_ref().map(TimeValue::seconds).transpose()?.unwrap_or(DEFAULT_MTIME),
            prefix: self.prefix.as_ref().map(|v| v.to_bytes("prefix")).transpose()?.unwrap_or_default(),
            comment: self.comment.as_ref().map(|v| v.to_bytes("comment")).transpose()?.unwrap_or_default(),
            max_bytes,
        };
        Ok((entries, options))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact::{self, ArtifactLimits, InspectOptions};

    fn file(name: &[u8], data: &[u8]) -> ArchiveEntry {
        ArchiveEntry { name: name.to_vec(), data: data.to_vec(), ..Default::default() }
    }

    fn hostile_entries() -> Vec<ArchiveEntry> {
        vec![
            file(b"ok.txt", b"hello hello hello hello"),
            ArchiveEntry { method: Some(ZipMethod::Stored), mtime: Some(1_700_000_000), ..file(b"../../escape.txt", b"climb") },
            file(b"/abs/root.txt", b"abs"),
            ArchiveEntry { kind: EntryKind::Symlink, data: b"/etc/hostname".to_vec(), ..file(b"link", b"") },
            ArchiveEntry { kind: EntryKind::Dir, mode: Some(0o700), ..file(b"d", b"") },
        ]
    }

    #[test]
    fn zip_entries_round_trip_through_the_artifact_parser() {
        let built = build_archive(&hostile_entries(), &ArchiveOptions::default()).unwrap();
        assert_eq!(built.entries.len(), 5);
        assert_eq!(built.entries[4].name.text, "d/");
        assert_eq!(built.entries[3].mode, "120777");
        assert_eq!(built.entries[4].mode, "40700");
        assert_eq!(built.entries[1].mtime, "2023-11-14T22:13:20+00:00");
        assert_eq!(built.entries[1].unsafe_name.as_deref(), Some("has a .. component"));
        assert_eq!(built.entries[2].unsafe_name.as_deref(), Some("absolute"));
        assert!(built.warnings.iter().any(|w| w.contains("symlink")));
        let report = artifact::inspect(&built.data, &InspectOptions::default());
        assert_eq!(report.detected.kind, "zip");
        let archive = report.archive.expect("archive report");
        let names: Vec<String> = archive.entries.iter().map(|e| e.name.clone()).collect();
        assert_eq!(names, ["ok.txt", "../../escape.txt", "/abs/root.txt", "link", "d/"]);
        assert!(archive.entries[3].is_symlink);
        assert_eq!(archive.entries[3].link_target.as_deref(), Some("/etc/hostname"));
        assert!(archive.entries[4].is_dir);
        // The two climbing/absolute names and the symlink to an absolute target.
        assert_eq!(archive.unsafe_entries, 3);
        let limits = ArtifactLimits::default();
        for (name, want) in [("ok.txt", &b"hello hello hello hello"[..]), ("../../escape.txt", b"climb"), ("link", b"/etc/hostname")] {
            let got = artifact::extract_entry(&built.data, name, &limits).unwrap();
            assert_eq!(got.bytes, want, "{name}");
            assert_eq!(got.crc_ok, Some(true), "{name}");
        }
        // Same spec, same bytes.
        assert_eq!(build_archive(&hostile_entries(), &ArchiveOptions::default()).unwrap().data, built.data);
    }

    #[test]
    fn zip_headers_carry_the_chosen_time_method_and_unix_mode() {
        let e = ArchiveEntry { mtime: Some(1_700_000_000), method: Some(ZipMethod::Stored), ..file(b"a", b"xyz") };
        let b = build_archive(&[e], &ArchiveOptions::default()).unwrap();
        let d = &b.data;
        assert_eq!(&d[..4], b"PK\x03\x04");
        assert_eq!(u16::from_le_bytes([d[8], d[9]]), 0, "stored");
        // 2023-11-14 22:13:20 UTC
        let time = u16::from_le_bytes([d[10], d[11]]);
        let date = u16::from_le_bytes([d[12], d[13]]);
        assert_eq!((time >> 11, (time >> 5) & 63, (time & 31) * 2), (22, 13, 20));
        assert_eq!((1980 + (date >> 9), (date >> 5) & 15, date & 31), (2023, 11, 14));
        assert_eq!(&d[30..34], b"axyz");
        let cd = d.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        let ext = u32::from_le_bytes([d[cd + 38], d[cd + 39], d[cd + 40], d[cd + 41]]);
        assert_eq!(ext >> 16, 0o100644);
        assert_eq!(d[cd + 5], 3, "made by Unix");
    }

    #[test]
    fn a_prefix_makes_a_polyglot_that_still_lists() {
        let opts = ArchiveOptions { prefix: b"GIF89a\x01\x00\x01\x00".to_vec(), comment: b"c".to_vec(), ..Default::default() };
        let b = build_archive(&[file(b"x.txt", b"inner")], &opts).unwrap();
        assert!(b.data.starts_with(b"GIF89a"));
        assert_eq!(b.entries[0].offset, 10);
        assert!(b.data.ends_with(b"\x01\x00c"));
        // Identified by its first bytes, with the ZIP found inside.
        let report = artifact::inspect(&b.data, &InspectOptions::default());
        assert_eq!(report.detected.kind, "gif");
        assert!(report.embedded_signatures.iter().any(|s| s.kind == "zip" && s.offset == 10), "{:?}", report.embedded_signatures);
        // Offsets count the prefix: the end record points at the central directory, which
        // points at the local header, both from the start of the file.
        let d = &b.data;
        let eocd = d.len() - 22 - 1;
        assert_eq!(&d[eocd..eocd + 4], b"PK\x05\x06");
        let cd = u32::from_le_bytes(d[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        assert_eq!(&d[cd..cd + 4], b"PK\x01\x02");
        let local = u32::from_le_bytes(d[cd + 42..cd + 46].try_into().unwrap()) as usize;
        assert_eq!(local, 10);
        assert_eq!(&d[local..local + 4], b"PK\x03\x04");
    }

    #[test]
    fn non_utf8_and_nul_names_are_written_exactly() {
        let b = build_archive(&[file(b"a\xff\x00b", b"1"), file("é".as_bytes(), b"2")], &ArchiveOptions::default()).unwrap();
        assert_eq!(&b.data[30..34], b"a\xff\x00b");
        assert_eq!(u16::from_le_bytes([b.data[6], b.data[7]]) & 0x0800, 0);
        assert!(b.entries[0].name.hex.is_some());
        assert_eq!(b.entries[0].unsafe_name.as_deref(), Some("contains NUL"));
        let second = b.entries[1].offset;
        assert_eq!(u16::from_le_bytes([b.data[second + 6], b.data[second + 7]]) & 0x0800, 0x0800);
    }

    #[test]
    fn tar_and_tar_gz_list_with_long_names_and_links() {
        let long = format!("{}/deep.txt", "x".repeat(120));
        let mut entries = hostile_entries();
        entries.push(file(long.as_bytes(), b"long"));
        entries.push(ArchiveEntry { kind: EntryKind::Symlink, data: format!("/{}", "y".repeat(150)).into_bytes(), ..file(b"longlink", b"") });
        for e in &mut entries {
            e.method = None;
        }
        let tar = build_archive(&entries, &ArchiveOptions { format: ArchiveFormat::Tar, ..Default::default() }).unwrap();
        assert_eq!(tar.data.len() % 512, 0);
        let report = artifact::inspect(&tar.data, &InspectOptions::default());
        assert_eq!(report.detected.kind, "tar");
        let archive = report.archive.unwrap();
        let names: Vec<&str> = archive.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&long.as_str()), "{names:?}");
        assert!(names.contains(&"../../escape.txt"));
        let got = artifact::extract_entry(&tar.data, &long, &ArtifactLimits::default()).unwrap();
        assert_eq!(got.bytes, b"long");

        let tgz = build_archive(&entries, &ArchiveOptions { format: ArchiveFormat::TarGz, ..Default::default() }).unwrap();
        assert_eq!(&tgz.data[..2], b"\x1f\x8b");
        let mut plain = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&tgz.data[..]), &mut plain).unwrap();
        assert_eq!(plain, tar.data);
    }

    #[test]
    fn gzip_carries_name_and_time() {
        let e = ArchiveEntry { mtime: Some(1_000_000), ..file(b"../evil.txt", b"payload") };
        let b = build_archive(&[e], &ArchiveOptions { format: ArchiveFormat::Gzip, ..Default::default() }).unwrap();
        assert_eq!(&b.data[..4], b"\x1f\x8b\x08\x08");
        assert_eq!(u32::from_le_bytes([b.data[4], b.data[5], b.data[6], b.data[7]]), 1_000_000);
        assert_eq!(&b.data[10..22], b"../evil.txt\0");
        let mut plain = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&b.data[..]), &mut plain).unwrap();
        assert_eq!(plain, b"payload");
        assert!(build_archive(&[file(b"a", b""), file(b"b", b"")], &ArchiveOptions { format: ArchiveFormat::Gzip, ..Default::default() }).is_err());
        assert!(build_archive(&[file(b"a\0", b"")], &ArchiveOptions { format: ArchiveFormat::Gzip, ..Default::default() }).is_err());
    }

    #[test]
    fn limits_and_ranges_are_enforced() {
        assert_eq!(
            build_archive(&[file(b"a", &[0u8; 5000])], &ArchiveOptions { max_bytes: 4096, ..Default::default() }).unwrap_err(),
            BuildError::TooLarge(4096)
        );
        let b = build_archive(&[ArchiveEntry { mtime: Some(0), ..file(b"a", b"") }], &ArchiveOptions::default()).unwrap();
        assert!(b.warnings.iter().any(|w| w.contains("outside the ZIP date range")));
        assert!(build_archive(&[file(b"a", b"")], &ArchiveOptions { format: ArchiveFormat::Tar, prefix: b"x".to_vec(), ..Default::default() }).is_err());
    }

    #[test]
    fn json_specs_resolve_kinds_modes_and_times() {
        let spec: ArchiveSpec = serde_json::from_str(
            r#"{"format":"zip","mtime":"2020-02-03T04:05:06Z","entries":[
                {"name":"../a","data":{"hex":"00ff"},"method":"stored","mode":"0600"},
                {"name":"l","kind":"symlink","target":"/etc/passwd"},
                {"name":"d/","kind":"dir","mtime":0}]}"#,
        )
        .unwrap();
        let (entries, opts) = spec.resolve(1 << 20).unwrap();
        assert_eq!(entries[0].data, vec![0, 255]);
        assert_eq!(entries[0].mode, Some(0o600));
        assert_eq!(entries[1].data, b"/etc/passwd");
        assert_eq!(entries[2].mtime, Some(0));
        assert_eq!(opts.default_mtime, 1_580_702_706);
        for bad in [
            r#"{"entries":[{"name":"l","kind":"symlink"}]}"#,
            r#"{"entries":[{"name":"f","target":"x"}]}"#,
            r#"{"entries":[{"name":"d","kind":"dir","data":"x"}]}"#,
            r#"{"entries":[{"name":""}]}"#,
            r#"{"entries":[{"name":"f","mode":"0999"}]}"#,
            r#"{"entries":[{"name":"f","mtime":"yesterday"}]}"#,
        ] {
            let spec: ArchiveSpec = serde_json::from_str(bad).unwrap();
            assert!(spec.resolve(1 << 20).is_err(), "{bad}");
        }
        assert_eq!(parse_time("2024-01-31").unwrap(), 1_706_659_200);
        assert_eq!(parse_mode("755").unwrap(), 0o755);
    }
}
