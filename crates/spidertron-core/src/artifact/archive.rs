//! ZIP, gzip and tar listings and bounded single-entry extraction.
//!
//! Declared sizes are never trusted for allocation: decompression always runs through a
//! byte cap, entry counts are capped, and the listing reports compression ratios, overlapping
//! entries and unsafe names so decompression bombs and path-traversal archives are visible
//! before anything is extracted.

use super::{check_extract_size, sniff, trailing, u16_le, u32_le, u64_le, unsafe_entry_name, ArtifactError, ArtifactLimits, TrailingData};
use chrono::{DateTime, NaiveDate};
use flate2::read::{DeflateDecoder, GzDecoder};
use serde::Serialize;
use std::io::Read;

/// Entries whose first bytes are decompressed to identify their type.
const MAX_SNIFFED_ENTRIES: usize = 256;
const SNIFF_BYTES: u64 = 512;
const MAX_TAR_META: u64 = 64 * 1024;

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct ArchiveEntry {
    pub name: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub encrypted: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_dir: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_symlink: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crc32: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Why the name would be unsafe as an extraction path (`..`, absolute, drive letter...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsafe_name: Option<&'static str>,
    /// The content type of the entry's first bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detected: Option<&'static str>,
    /// The entry itself is an archive or compressed file.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub nested_archive: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct GzipInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified: Option<String>,
    pub os: String,
    /// The size modulo 2^32 stored in the trailer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trailer_size: Option<u32>,
    /// Bytes actually produced, up to the decompression limit.
    pub decompressed_bytes: u64,
    pub decompression_limit_reached: bool,
    pub inner_kind: String,
    pub inner_description: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct ArchiveReport {
    /// `zip`, `gzip`, `tar` or `tar.gz`.
    pub format: String,
    /// What a ZIP file is used as, judged by its entry names (OOXML, JAR, APK, ODF/EPUB).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtype: Option<&'static str>,
    /// Entries in the archive (declared by a ZIP central directory, or counted).
    pub entry_count: u64,
    pub entries: Vec<ArchiveEntry>,
    pub entries_truncated: bool,
    pub total_uncompressed: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_compressed: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression_ratio: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gzip: Option<GzipInfo>,
    /// Bytes before the first ZIP entry (a self-extractor stub, or an image the archive was
    /// appended to).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trailing_data: Option<TrailingData>,
    pub unsafe_entries: u64,
    pub encrypted_entries: u64,
    /// Declared sizes or ratios look like a decompression bomb.
    pub bomb_suspected: bool,
    pub warnings: Vec<String>,
}

pub fn inspect_archive(bytes: &[u8], kind: &str, limits: &ArtifactLimits) -> Option<ArchiveReport> {
    match kind {
        "zip" => Some(zip_listing(bytes, limits)),
        "gzip" => Some(gzip_listing(bytes, limits)),
        "tar" => {
            let mut r = ArchiveReport { format: "tar".into(), ..Default::default() };
            let mut reader: &[u8] = bytes;
            let consumed = tar_walk(&mut reader, limits, &mut r, None).ok().flatten();
            finish_tar(&mut r, limits);
            if let Some(TarEnd::At(end)) = consumed {
                // Zero padding after the end-of-archive blocks is normal; only report data.
                let rest = &bytes[end.min(bytes.len())..];
                if rest.iter().any(|&b| b != 0) {
                    r.trailing_data = trailing(bytes, end);
                }
            }
            Some(r)
        }
        _ => None,
    }
}

pub fn extract_archive_entry(bytes: &[u8], kind: &str, name: &str, limits: &ArtifactLimits) -> Result<(Vec<u8>, Option<bool>), ArtifactError> {
    match kind {
        "zip" => zip_extract(bytes, name, limits),
        "tar" => {
            let mut reader: &[u8] = bytes;
            tar_extract(&mut reader, name, limits).map(|d| (d, None))
        }
        "gzip" => {
            let mut head = Vec::new();
            GzDecoder::new(bytes).take(SNIFF_BYTES * 2).read_to_end(&mut head).map_err(|e| ArtifactError::Malformed(format!("gzip: {e}")))?;
            if looks_like_tar(&head) {
                let mut reader = GzDecoder::new(bytes).take(limits.max_decompressed_bytes);
                return tar_extract(&mut reader, name, limits).map(|d| (d, None));
            }
            let stored = gzip_header(bytes).ok().and_then(|h| h.original_name);
            if name != "-" && Some(name) != stored.as_deref() {
                return Err(ArtifactError::NotFound(format!(
                    "this gzip file holds one stream{}; extract it with the name '-'",
                    stored.map(|n| format!(" (originally named {n:?})")).unwrap_or_default()
                )));
            }
            let mut out = Vec::new();
            GzDecoder::new(bytes)
                .take(limits.max_extract_bytes + 1)
                .read_to_end(&mut out)
                .map_err(|e| ArtifactError::Malformed(format!("gzip: {e}")))?;
            check_extract_size(out.len() as u64, limits)?;
            Ok((out, None))
        }
        other => Err(ArtifactError::Unsupported(format!("cannot extract entries from {other} data; only ZIP, tar and gzip are supported"))),
    }
}

// ---------------------------------------------------------------------------------------------
// ZIP

fn zip_method(m: u16) -> String {
    match m {
        0 => "stored".into(),
        8 => "deflate".into(),
        9 => "deflate64".into(),
        12 => "bzip2".into(),
        14 => "lzma".into(),
        93 => "zstd".into(),
        95 => "xz".into(),
        98 => "ppmd".into(),
        99 => "aes".into(),
        other => format!("method {other}"),
    }
}

fn dos_time(date: u16, time: u16) -> Option<String> {
    let (y, mo, d) = (1980 + (date >> 9) as i32, ((date >> 5) & 0xf) as u32, (date & 0x1f) as u32);
    let (h, mi, s) = ((time >> 11) as u32, ((time >> 5) & 0x3f) as u32, ((time & 0x1f) * 2) as u32);
    NaiveDate::from_ymd_opt(y, mo, d)?.and_hms_opt(h, mi, s.min(59)).map(|t| t.format("%Y-%m-%dT%H:%M:%S").to_string())
}

struct CdEntry {
    entry: ArchiveEntry,
    method: u16,
    flags: u16,
    crc: u32,
    local_offset: u64,
}

struct ZipLayout {
    entries_declared: u64,
    cd_offset: u64,
    cd_size: u64,
    eocd_end: usize,
    comment: Option<String>,
    /// Added to every stored offset: bytes in front of the archive.
    shift: u64,
}

fn find_eocd(b: &[u8]) -> Option<ZipLayout> {
    if b.len() < 22 {
        return None;
    }
    let lowest = b.len().saturating_sub(22 + 0xffff);
    let mut i = b.len() - 22;
    loop {
        if &b[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16_le(b, i + 20)? as usize;
            if i + 22 + comment_len <= b.len() {
                let mut layout = ZipLayout {
                    entries_declared: u16_le(b, i + 10)? as u64,
                    cd_size: u32_le(b, i + 12)? as u64,
                    cd_offset: u32_le(b, i + 16)? as u64,
                    eocd_end: i + 22 + comment_len,
                    comment: (comment_len > 0).then(|| super::bounded_text(&b[i + 22..i + 22 + comment_len], 4096).0),
                    shift: 0,
                };
                // ZIP64 end of central directory, through its locator just before the EOCD.
                let zip64 = layout.entries_declared == 0xffff || layout.cd_size == 0xffff_ffff || layout.cd_offset == 0xffff_ffff;
                if zip64 && i >= 20 && &b[i - 20..i - 16] == b"PK\x06\x07" {
                    let rec = u64_le(b, i - 12)? as usize;
                    if b.get(rec..rec + 4) == Some(b"PK\x06\x06".as_slice()) {
                        layout.entries_declared = u64_le(b, rec + 32)?;
                        layout.cd_size = u64_le(b, rec + 40)?;
                        layout.cd_offset = u64_le(b, rec + 48)?;
                    }
                }
                // When the stored offsets are relative to a later start (data was put in
                // front of the archive), the central directory ends before the EOCD.
                let cd_end = layout.cd_offset.checked_add(layout.cd_size)?;
                let eocd_start = if zip64 && i >= 20 && &b[i - 20..i - 16] == b"PK\x06\x07" {
                    u64_le(b, i - 12)?
                } else {
                    i as u64
                };
                if eocd_start > cd_end {
                    let shift = eocd_start - cd_end;
                    if b.get((layout.cd_offset + shift) as usize..(layout.cd_offset + shift) as usize + 4) == Some(b"PK\x01\x02".as_slice()) {
                        layout.shift = shift;
                    }
                }
                return Some(layout);
            }
        }
        if i == lowest {
            return None;
        }
        i -= 1;
    }
}

fn zip64_sizes(extra: &[u8], mut size: u64, mut csize: u64, mut offset: u64) -> (u64, u64, u64) {
    let mut p = 0;
    while p + 4 <= extra.len() {
        let id = u16_le(extra, p).unwrap_or(0);
        let len = u16_le(extra, p + 2).unwrap_or(0) as usize;
        let data = &extra[p + 4..(p + 4 + len).min(extra.len())];
        if id == 0x0001 {
            let mut q = 0;
            if size == 0xffff_ffff {
                size = u64_le(data, q).unwrap_or(size);
                q += 8;
            }
            if csize == 0xffff_ffff {
                csize = u64_le(data, q).unwrap_or(csize);
                q += 8;
            }
            if offset == 0xffff_ffff {
                offset = u64_le(data, q).unwrap_or(offset);
            }
        }
        p += 4 + len;
    }
    (size, csize, offset)
}

fn read_central_directory(b: &[u8], layout: &ZipLayout, limits: &ArtifactLimits, warnings: &mut Vec<String>) -> (Vec<CdEntry>, bool) {
    let mut out = Vec::new();
    let mut p = (layout.cd_offset + layout.shift) as usize;
    let mut truncated = false;
    for i in 0..layout.entries_declared {
        if out.len() >= limits.max_entries {
            truncated = true;
            break;
        }
        if b.get(p..p + 4) != Some(b"PK\x01\x02".as_slice()) {
            warnings.push(format!("central directory record {i} at offset {p} is missing or damaged; listing stopped"));
            break;
        }
        let (Some(made_by), Some(flags), Some(method), Some(time), Some(date), Some(crc), Some(csize), Some(size), Some(nlen), Some(xlen), Some(clen), Some(ext_attr), Some(local)) = (
            u16_le(b, p + 4),
            u16_le(b, p + 8),
            u16_le(b, p + 10),
            u16_le(b, p + 12),
            u16_le(b, p + 14),
            u32_le(b, p + 16),
            u32_le(b, p + 20),
            u32_le(b, p + 24),
            u16_le(b, p + 28),
            u16_le(b, p + 30),
            u16_le(b, p + 32),
            u32_le(b, p + 38),
            u32_le(b, p + 42),
        ) else {
            warnings.push(format!("central directory record {i} is truncated"));
            break;
        };
        let (nlen, xlen, clen) = (nlen as usize, xlen as usize, clen as usize);
        let Some(raw_name) = b.get(p + 46..p + 46 + nlen) else {
            warnings.push(format!("central directory record {i} is truncated"));
            break;
        };
        let extra = b.get(p + 46 + nlen..p + 46 + nlen + xlen).unwrap_or(&[]);
        let comment = b.get(p + 46 + nlen + xlen..p + 46 + nlen + xlen + clen).unwrap_or(&[]);
        let name = if flags & 0x800 != 0 { String::from_utf8_lossy(raw_name).into_owned() } else { super::bounded_text(raw_name, 4096).0 };
        let (size, csize, local) = zip64_sizes(extra, size as u64, csize as u64, local as u64);
        let unix_mode = if made_by >> 8 == 3 { Some(ext_attr >> 16) } else { None };
        let is_symlink = unix_mode.is_some_and(|m| m & 0o170000 == 0o120000);
        let is_dir = name.ends_with('/') || unix_mode.is_some_and(|m| m & 0o170000 == 0o040000) || (ext_attr & 0x10 != 0 && size == 0);
        let actual_method = if method == 99 {
            // WinZip AES: the real method is in extra field 0x9901.
            find_extra(extra, 0x9901).and_then(|d| u16_le(d, 5)).unwrap_or(99)
        } else {
            method
        };
        let entry = ArchiveEntry {
            unsafe_name: unsafe_entry_name(&name),
            name,
            size,
            compressed_size: Some(csize),
            method: Some(if method == 99 { format!("aes ({})", zip_method(actual_method)) } else { zip_method(method) }),
            encrypted: flags & 1 != 0,
            is_dir,
            is_symlink,
            modified: dos_time(date, time),
            crc32: Some(format!("{crc:08x}")),
            comment: (!comment.is_empty()).then(|| super::bounded_text(comment, 1024).0),
            ..Default::default()
        };
        out.push(CdEntry { entry, method: actual_method, flags, crc, local_offset: local });
        p += 46 + nlen + xlen + clen;
    }
    if (out.len() as u64) < layout.entries_declared && !truncated && warnings.is_empty() {
        warnings.push(format!("the archive declares {} entries but only {} were found", layout.entries_declared, out.len()));
    }
    (out, truncated)
}

fn find_extra(extra: &[u8], want: u16) -> Option<&[u8]> {
    let mut p = 0;
    while p + 4 <= extra.len() {
        let id = u16_le(extra, p)?;
        let len = u16_le(extra, p + 2)? as usize;
        if id == want {
            return extra.get(p + 4..p + 4 + len);
        }
        p += 4 + len;
    }
    None
}

/// Where an entry's data begins, from its local header.
fn local_data_start(b: &[u8], offset: u64) -> Result<(usize, Vec<u8>), ArtifactError> {
    let o = offset as usize;
    if b.get(o..o + 4) != Some(b"PK\x03\x04".as_slice()) {
        return Err(ArtifactError::Malformed(format!("no local file header at offset {o}")));
    }
    let nlen = u16_le(b, o + 26).ok_or_else(|| ArtifactError::Malformed("local header truncated".into()))? as usize;
    let xlen = u16_le(b, o + 28).ok_or_else(|| ArtifactError::Malformed("local header truncated".into()))? as usize;
    let name = b.get(o + 30..o + 30 + nlen).ok_or_else(|| ArtifactError::Malformed("local header truncated".into()))?.to_vec();
    Ok((o + 30 + nlen + xlen, name))
}

/// Decompress up to `cap` bytes of an entry. Returns the bytes and whether more remained.
fn zip_read(b: &[u8], e: &CdEntry, shift: u64, cap: u64) -> Result<(Vec<u8>, bool), ArtifactError> {
    if e.flags & 1 != 0 {
        return Err(ArtifactError::Unsupported(format!("entry {:?} is encrypted; decryption is not supported", e.entry.name)));
    }
    let (start, _) = local_data_start(b, e.local_offset + shift)?;
    let csize = e.entry.compressed_size.unwrap_or(0) as usize;
    let data = b
        .get(start..start.saturating_add(csize))
        .ok_or_else(|| ArtifactError::Malformed(format!("entry {:?} runs past the end of the file", e.entry.name)))?;
    let mut out = Vec::new();
    match e.method {
        0 => out.extend_from_slice(&data[..data.len().min(cap as usize + 1)]),
        8 => {
            DeflateDecoder::new(data)
                .take(cap + 1)
                .read_to_end(&mut out)
                .map_err(|err| ArtifactError::Malformed(format!("entry {:?} does not inflate: {err}", e.entry.name)))?;
        }
        other => {
            return Err(ArtifactError::Unsupported(format!(
                "entry {:?} uses {}; only stored and deflate entries can be read",
                e.entry.name,
                zip_method(other)
            )))
        }
    }
    let more = out.len() as u64 > cap;
    out.truncate(cap as usize);
    Ok((out, more))
}

fn zip_subtype(entries: &[CdEntry]) -> Option<&'static str> {
    let has = |n: &str| entries.iter().any(|e| e.entry.name == n);
    let prefix = |p: &str| entries.iter().any(|e| e.entry.name.starts_with(p));
    if has("AndroidManifest.xml") && prefix("classes") {
        Some("Android package (APK)")
    } else if has("[Content_Types].xml") {
        if prefix("word/") {
            Some("Office Open XML document (DOCX)")
        } else if prefix("xl/") {
            Some("Office Open XML spreadsheet (XLSX)")
        } else if prefix("ppt/") {
            Some("Office Open XML presentation (PPTX)")
        } else {
            Some("Office Open XML package")
        }
    } else if has("mimetype") && (has("content.xml") || prefix("OEBPS/") || has("META-INF/container.xml")) {
        Some("OpenDocument or EPUB package")
    } else if has("META-INF/MANIFEST.MF") {
        Some("Java archive (JAR)")
    } else {
        None
    }
}

fn zip_listing(b: &[u8], limits: &ArtifactLimits) -> ArchiveReport {
    let mut r = ArchiveReport { format: "zip".into(), ..Default::default() };
    let Some(layout) = find_eocd(b) else {
        r.warnings.push("no end-of-central-directory record: the archive is truncated or damaged; listing local headers instead".into());
        zip_scan_local(b, limits, &mut r);
        return r;
    };
    if layout.shift > 0 {
        r.prefix_bytes = Some(layout.shift);
        r.warnings.push(format!("{} bytes precede the archive (self-extractor stub or a file it was appended to)", layout.shift));
    }
    r.comment = layout.comment.clone();
    r.entry_count = layout.entries_declared;
    let (cd, truncated) = read_central_directory(b, &layout, limits, &mut r.warnings);
    r.entries_truncated = truncated;
    if truncated {
        r.warnings.push(format!("the archive declares {} entries; only the first {} are listed", layout.entries_declared, cd.len()));
        r.bomb_suspected |= layout.entries_declared > limits.max_entries as u64 * 10;
    }
    r.subtype = zip_subtype(&cd);
    if layout.eocd_end < b.len() {
        r.trailing_data = trailing(b, layout.eocd_end);
        r.warnings.push(format!("{} bytes follow the end of the archive", b.len() - layout.eocd_end));
    }

    // Overlapping and shared local headers, and local names that differ from the central
    // directory (both are used by bombs and by scanner-evasion tricks).
    let mut spans: Vec<(u64, u64, usize)> = Vec::new();
    let mut name_mismatches = 0usize;
    for (i, e) in cd.iter().enumerate() {
        if let Ok((start, local_name)) = local_data_start(b, e.local_offset + layout.shift) {
            if local_name != e.entry.name.as_bytes() && String::from_utf8_lossy(&local_name) != e.entry.name {
                name_mismatches += 1;
            }
            spans.push((e.local_offset + layout.shift, start as u64 + e.entry.compressed_size.unwrap_or(0), i));
        }
    }
    spans.sort();
    let overlaps = spans.windows(2).filter(|w| w[1].0 < w[0].1).count();
    if overlaps > 0 {
        r.bomb_suspected = true;
        r.warnings.push(format!("{overlaps} entries overlap another entry's data (a technique used by zip bombs)"));
    }
    if name_mismatches > 0 {
        r.warnings.push(format!("{name_mismatches} entries have a local header name that differs from the central directory"));
    }

    let mut entries = Vec::with_capacity(cd.len());
    for (i, e) in cd.iter().enumerate() {
        let mut entry = e.entry.clone();
        r.total_uncompressed = r.total_uncompressed.saturating_add(entry.size);
        *r.total_compressed.get_or_insert(0) += entry.compressed_size.unwrap_or(0);
        if entry.encrypted {
            r.encrypted_entries += 1;
        }
        let csize = entry.compressed_size.unwrap_or(0);
        if csize > 0 && entry.size / csize.max(1) > 1000 && entry.size > 1 << 20 {
            r.bomb_suspected = true;
        }
        if i < MAX_SNIFFED_ENTRIES && !entry.is_dir && entry.size > 0 && !entry.encrypted {
            if let Ok((head, _)) = zip_read(b, e, layout.shift, SNIFF_BYTES) {
                let d = sniff(&head);
                entry.detected = Some(d.kind);
                entry.nested_archive = matches!(d.family, "archive" | "compressed");
                if entry.is_symlink {
                    let target = super::bounded_text(&head, 1024).0;
                    if target.starts_with('/') || target.split(['/', '\\']).any(|p| p == "..") {
                        entry.unsafe_name = entry.unsafe_name.or(Some("link points outside the archive"));
                    }
                    entry.link_target = Some(target);
                }
            }
        }
        if !entry.nested_archive {
            let lower = entry.name.to_ascii_lowercase();
            entry.nested_archive = [".zip", ".jar", ".apk", ".gz", ".tgz", ".tar", ".7z", ".rar", ".xz", ".bz2"].iter().any(|x| lower.ends_with(x));
        }
        if entry.unsafe_name.is_some() {
            r.unsafe_entries += 1;
        }
        entries.push(entry);
    }
    r.entries = entries;
    bomb_checks(&mut r, limits);
    r
}

fn bomb_checks(r: &mut ArchiveReport, limits: &ArtifactLimits) {
    if let Some(c) = r.total_compressed.filter(|c| *c > 0) {
        let ratio = r.total_uncompressed as f64 / c as f64;
        r.compression_ratio = Some((ratio * 100.0).round() / 100.0);
        if ratio > limits.max_compression_ratio && r.total_uncompressed > 1 << 20 {
            r.bomb_suspected = true;
            r.warnings.push(format!(
                "declared compression ratio {ratio:.0}:1 exceeds {:.0}:1 (likely decompression bomb)",
                limits.max_compression_ratio
            ));
        }
    }
    if r.total_uncompressed > limits.max_decompressed_bytes {
        r.bomb_suspected = true;
        r.warnings.push(format!(
            "declared uncompressed size {} exceeds the {}-byte limit",
            r.total_uncompressed, limits.max_decompressed_bytes
        ));
    }
    if r.unsafe_entries > 0 {
        r.warnings.push(format!("{} entries have unsafe names or links that point outside the archive (path traversal risk)", r.unsafe_entries));
    }
    if r.encrypted_entries > 0 {
        r.warnings.push(format!("{} entries are encrypted", r.encrypted_entries));
    }
}

/// Without a central directory: walk local headers from the start.
fn zip_scan_local(b: &[u8], limits: &ArtifactLimits, r: &mut ArchiveReport) {
    let mut p = 0usize;
    while b.get(p..p + 4) == Some(b"PK\x03\x04".as_slice()) {
        if r.entries.len() >= limits.max_entries {
            r.entries_truncated = true;
            break;
        }
        let (Some(flags), Some(method), Some(csize), Some(size), Some(nlen), Some(xlen)) =
            (u16_le(b, p + 6), u16_le(b, p + 8), u32_le(b, p + 18), u32_le(b, p + 22), u16_le(b, p + 26), u16_le(b, p + 28))
        else {
            break;
        };
        let Some(raw) = b.get(p + 30..p + 30 + nlen as usize) else { break };
        let name = String::from_utf8_lossy(raw).into_owned();
        r.entries.push(ArchiveEntry {
            unsafe_name: unsafe_entry_name(&name),
            name,
            size: size as u64,
            compressed_size: Some(csize as u64),
            method: Some(zip_method(method)),
            encrypted: flags & 1 != 0,
            ..Default::default()
        });
        r.total_uncompressed = r.total_uncompressed.saturating_add(size as u64);
        if flags & 8 != 0 {
            r.warnings.push("an entry stores its sizes after its data (data descriptor); the scan stopped there".into());
            break;
        }
        p += 30 + nlen as usize + xlen as usize + csize as usize;
    }
    r.entry_count = r.entries.len() as u64;
    r.unsafe_entries = r.entries.iter().filter(|e| e.unsafe_name.is_some()).count() as u64;
    bomb_checks(r, limits);
}

fn zip_extract(b: &[u8], name: &str, limits: &ArtifactLimits) -> Result<(Vec<u8>, Option<bool>), ArtifactError> {
    let layout = find_eocd(b).ok_or_else(|| ArtifactError::Malformed("no ZIP central directory; cannot locate entries".into()))?;
    let mut warnings = Vec::new();
    let unbounded = ArtifactLimits { max_entries: usize::MAX, ..limits.clone() };
    let (cd, _) = read_central_directory(b, &layout, &unbounded, &mut warnings);
    let e = cd
        .iter()
        .find(|e| e.entry.name == name)
        .ok_or_else(|| ArtifactError::NotFound(format!("no entry named {name:?} in the archive")))?;
    if e.entry.is_dir {
        return Err(ArtifactError::Unsupported(format!("{name:?} is a directory")));
    }
    let (data, more) = zip_read(b, e, layout.shift, limits.max_extract_bytes)?;
    if more {
        return Err(ArtifactError::Limit(format!(
            "entry {name:?} expands past the {}-byte extraction limit (declared {} bytes)",
            limits.max_extract_bytes, e.entry.size
        )));
    }
    let mut crc = flate2::Crc::new();
    crc.update(&data);
    Ok((data, Some(crc.sum() == e.crc)))
}

// ---------------------------------------------------------------------------------------------
// gzip

fn gzip_os(b: u8) -> String {
    match b {
        0 => "FAT".into(),
        3 => "Unix".into(),
        7 => "Macintosh".into(),
        11 => "NTFS".into(),
        255 => "unknown".into(),
        n => format!("os {n}"),
    }
}

fn gzip_header(b: &[u8]) -> Result<GzipInfo, String> {
    if b.len() < 18 {
        return Err("the gzip header is truncated".into());
    }
    let flags = b[3];
    let mtime = u32_le(b, 4).unwrap_or(0);
    let mut info = GzipInfo {
        os: gzip_os(b[9]),
        modified: (mtime != 0).then(|| DateTime::from_timestamp(mtime as i64, 0).map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())).flatten(),
        trailer_size: u32_le(b, b.len() - 4),
        ..Default::default()
    };
    let mut p = 10;
    if flags & 4 != 0 {
        let xlen = u16_le(b, p).ok_or("truncated extra field")? as usize;
        p += 2 + xlen;
    }
    let cstring = |p: &mut usize| -> Result<String, String> {
        let rest = b.get(*p..).ok_or("truncated header")?;
        let end = rest.iter().position(|&c| c == 0).ok_or("unterminated header string")?;
        *p += end + 1;
        Ok(super::bounded_text(&rest[..end], 1024).0)
    };
    if flags & 8 != 0 {
        info.original_name = Some(cstring(&mut p)?);
    }
    if flags & 16 != 0 {
        info.comment = Some(cstring(&mut p)?);
    }
    Ok(info)
}

fn gzip_listing(b: &[u8], limits: &ArtifactLimits) -> ArchiveReport {
    let mut r = ArchiveReport { format: "gzip".into(), ..Default::default() };
    let mut info = match gzip_header(b) {
        Ok(i) => i,
        Err(e) => {
            r.warnings.push(e);
            return r;
        }
    };
    let mut head = Vec::new();
    let head_result = GzDecoder::new(b).take(SNIFF_BYTES * 2).read_to_end(&mut head);
    if let Err(e) = head_result {
        if head.is_empty() {
            r.warnings.push(format!("the stream does not decompress: {e}"));
        }
    }
    let inner = sniff(&head);
    info.inner_kind = inner.kind.to_string();
    info.inner_description = inner.description.to_string();
    if looks_like_tar(&head) {
        r.format = "tar.gz".into();
        info.inner_kind = "tar".into();
        info.inner_description = "tar archive".into();
        let mut counter = CountingReader { inner: GzDecoder::new(b).take(limits.max_decompressed_bytes + 1), count: 0 };
        let _ = tar_walk(&mut counter, limits, &mut r, None);
        finish_tar(&mut r, limits);
        // Drain what remains (bounded) to measure the real size.
        let _ = std::io::copy(&mut counter, &mut std::io::sink());
        info.decompressed_bytes = counter.count.min(limits.max_decompressed_bytes);
        info.decompression_limit_reached = counter.count > limits.max_decompressed_bytes;
    } else {
        let mut reader = GzDecoder::new(b).take(limits.max_decompressed_bytes + 1);
        let n = std::io::copy(&mut reader, &mut std::io::sink());
        match n {
            Ok(n) => {
                info.decompressed_bytes = n.min(limits.max_decompressed_bytes);
                info.decompression_limit_reached = n > limits.max_decompressed_bytes;
            }
            Err(e) => r.warnings.push(format!("decompression failed: {e} (truncated or corrupt)")),
        }
        r.entry_count = 1;
        r.entries.push(ArchiveEntry {
            name: info.original_name.clone().unwrap_or_else(|| "-".into()),
            size: info.decompressed_bytes,
            compressed_size: Some(b.len() as u64),
            method: Some("deflate".into()),
            detected: Some(inner.kind),
            nested_archive: matches!(inner.family, "archive" | "compressed"),
            unsafe_name: info.original_name.as_deref().and_then(unsafe_entry_name),
            ..Default::default()
        });
        r.total_uncompressed = info.decompressed_bytes;
    }
    if info.decompression_limit_reached {
        r.bomb_suspected = true;
        r.warnings.push(format!("decompression stopped at the {}-byte limit", limits.max_decompressed_bytes));
    }
    let real = info.decompressed_bytes;
    r.total_compressed = Some(b.len() as u64);
    if !info.decompression_limit_reached {
        r.total_uncompressed = real;
    }
    r.gzip = Some(info);
    let ratio = real as f64 / b.len().max(1) as f64;
    r.compression_ratio = Some((ratio * 100.0).round() / 100.0);
    if ratio > limits.max_compression_ratio && real > 1 << 20 {
        r.bomb_suspected = true;
        r.warnings.push(format!("compression ratio {ratio:.0}:1 exceeds {:.0}:1 (likely decompression bomb)", limits.max_compression_ratio));
    }
    r
}

struct CountingReader<R> {
    inner: R,
    count: u64,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count += n as u64;
        Ok(n)
    }
}

// ---------------------------------------------------------------------------------------------
// tar

fn octal(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        // GNU base-256 for large values.
        let mut v: u64 = (field[0] & 0x7f) as u64;
        for &b in &field[1..] {
            v = v.checked_mul(256)?.checked_add(b as u64)?;
        }
        return Some(v);
    }
    let s: String = field.iter().take_while(|&&b| b != 0).map(|&b| b as char).collect();
    let s = s.trim();
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

fn header_checksum_ok(h: &[u8]) -> bool {
    let stored = match octal(&h[148..156]) {
        Some(v) => v,
        None => return false,
    };
    let sum: u64 = h.iter().enumerate().map(|(i, &b)| if (148..156).contains(&i) { 32 } else { b as u64 }).sum();
    stored == sum
}

pub(crate) fn looks_like_tar(b: &[u8]) -> bool {
    b.len() >= 512 && &b[257..262] == b"ustar" && header_checksum_ok(&b[..512])
}

fn cstr(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

enum TarEnd {
    At(usize),
}

fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = r.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn skip<R: Read>(r: &mut R, n: u64) -> std::io::Result<u64> {
    std::io::copy(&mut r.take(n), &mut std::io::sink())
}

/// Walk a tar stream. With `want`, stop at that entry and return its data in `found`.
/// Returns where the archive ended, when it ended with end-of-archive blocks.
fn tar_walk<R: Read>(r: &mut R, limits: &ArtifactLimits, report: &mut ArchiveReport, mut want: Option<(&str, &mut Option<Vec<u8>>)>) -> Result<Option<TarEnd>, ArtifactError> {
    let mut pos = 0usize;
    let mut long_name: Option<String> = None;
    let mut long_link: Option<String> = None;
    let mut pax_path: Option<String> = None;
    let mut pax_link: Option<String> = None;
    let mut zero_blocks = 0;
    let mut header = [0u8; 512];
    loop {
        let n = read_full(r, &mut header).map_err(|e| ArtifactError::Malformed(format!("tar: {e}")))?;
        if n == 0 {
            report.warnings.push("the tar archive ends without end-of-archive blocks".into());
            return Ok(None);
        }
        if n < 512 {
            report.warnings.push(format!("the tar archive is truncated at offset {pos}"));
            return Ok(None);
        }
        pos += 512;
        if header.iter().all(|&b| b == 0) {
            zero_blocks += 1;
            if zero_blocks == 2 {
                return Ok(Some(TarEnd::At(pos)));
            }
            continue;
        }
        zero_blocks = 0;
        if !header_checksum_ok(&header) {
            report.warnings.push(format!("bad tar header checksum at offset {}; listing stopped", pos - 512));
            return Ok(None);
        }
        let size = octal(&header[124..136]).ok_or_else(|| ArtifactError::Malformed("bad tar size field".into()))?;
        let padded = size.div_ceil(512).saturating_mul(512);
        let typeflag = header[156];
        if matches!(typeflag, b'L' | b'K' | b'x') {
            if size > MAX_TAR_META {
                report.warnings.push(format!("a {size}-byte tar metadata record exceeds {MAX_TAR_META} bytes; listing stopped"));
                return Ok(None);
            }
            let mut meta = vec![0u8; size as usize];
            if read_full(r, &mut meta).map_err(|e| ArtifactError::Malformed(format!("tar: {e}")))? < size as usize {
                report.warnings.push("the tar archive is truncated inside a metadata record".into());
                return Ok(None);
            }
            skip(r, padded - size).map_err(|e| ArtifactError::Malformed(format!("tar: {e}")))?;
            pos += padded as usize;
            match typeflag {
                b'L' => long_name = Some(cstr(&meta)),
                b'K' => long_link = Some(cstr(&meta)),
                _ => {
                    for (k, v) in pax_records(&meta) {
                        match k.as_str() {
                            "path" => pax_path = Some(v),
                            "linkpath" => pax_link = Some(v),
                            _ => {}
                        }
                    }
                }
            }
            continue;
        }
        let mut name = cstr(&header[0..100]);
        if &header[257..262] == b"ustar" {
            let prefix = cstr(&header[345..500]);
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}");
            }
        }
        let name = pax_path.take().or(long_name.take()).unwrap_or(name);
        let link = pax_link.take().or(long_link.take()).unwrap_or_else(|| cstr(&header[157..257]));
        let is_link = matches!(typeflag, b'1' | b'2');
        if let Some((wanted, found)) = want.as_mut() {
            if name == *wanted && matches!(typeflag, b'0' | 0 | b'7') {
                check_extract_size(size, limits)?;
                let mut data = vec![0u8; size as usize];
                if read_full(r, &mut data).map_err(|e| ArtifactError::Malformed(format!("tar: {e}")))? < size as usize {
                    return Err(ArtifactError::Malformed(format!("entry {name:?} is truncated")));
                }
                **found = Some(data);
                return Ok(None);
            }
        }
        report.entry_count += 1;
        if report.entries.len() < limits.max_entries {
            let unsafe_link = is_link && (link.starts_with('/') || link.split(['/', '\\']).any(|p| p == ".."));
            let entry = ArchiveEntry {
                unsafe_name: unsafe_entry_name(&name).or(unsafe_link.then_some("link points outside the archive")),
                name,
                size,
                is_dir: typeflag == b'5',
                is_symlink: typeflag == b'2',
                link_target: is_link.then(|| link.clone()),
                modified: octal(&header[136..148]).and_then(|t| DateTime::from_timestamp(t as i64, 0)).map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
                method: (!matches!(typeflag, b'0' | 0 | b'5' | b'2' | b'1' | b'7')).then(|| format!("type {}", typeflag as char)),
                ..Default::default()
            };
            report.entries.push(entry);
        } else {
            report.entries_truncated = true;
        }
        report.total_uncompressed = report.total_uncompressed.saturating_add(size);
        // Sniff the first bytes of regular files, then skip the rest.
        let mut consumed = 0u64;
        if matches!(typeflag, b'0' | 0 | b'7') && size > 0 && report.entries.len() <= MAX_SNIFFED_ENTRIES && !report.entries_truncated {
            let mut head = vec![0u8; size.min(SNIFF_BYTES) as usize];
            consumed = read_full(r, &mut head).map_err(|e| ArtifactError::Malformed(format!("tar: {e}")))? as u64;
            if let Some(last) = report.entries.last_mut() {
                let d = sniff(&head[..consumed as usize]);
                last.detected = Some(d.kind);
                last.nested_archive = matches!(d.family, "archive" | "compressed");
            }
        }
        let skipped = skip(r, padded - consumed).map_err(|e| ArtifactError::Malformed(format!("tar: {e}")))?;
        if skipped < padded - consumed {
            report.warnings.push(format!("the tar archive is truncated inside entry {:?}", report.entries.last().map(|e| e.name.as_str()).unwrap_or("?")));
            return Ok(None);
        }
        pos += padded as usize;
    }
}

fn pax_records(meta: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < meta.len() {
        let Some(sp) = meta[p..].iter().position(|&b| b == b' ') else { break };
        let Some(len) = std::str::from_utf8(&meta[p..p + sp]).ok().and_then(|s| s.parse::<usize>().ok()) else { break };
        if len == 0 || p + len > meta.len() {
            break;
        }
        let rec = &meta[p + sp + 1..p + len];
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = rec.iter().position(|&b| b == b'=') {
            out.push((String::from_utf8_lossy(&rec[..eq]).into_owned(), String::from_utf8_lossy(&rec[eq + 1..]).into_owned()));
        }
        p += len;
    }
    out
}

fn finish_tar(r: &mut ArchiveReport, limits: &ArtifactLimits) {
    r.unsafe_entries = r.entries.iter().filter(|e| e.unsafe_name.is_some()).count() as u64;
    if r.entries_truncated {
        r.warnings.push(format!("{} entries; only the first {} are listed", r.entry_count, r.entries.len()));
    }
    bomb_checks(r, limits);
}

fn tar_extract<R: Read>(r: &mut R, name: &str, limits: &ArtifactLimits) -> Result<Vec<u8>, ArtifactError> {
    let mut scratch = ArchiveReport::default();
    let unbounded = ArtifactLimits { max_entries: 0, ..limits.clone() };
    let mut found = None;
    tar_walk(r, &unbounded, &mut scratch, Some((name, &mut found)))?;
    found.ok_or_else(|| ArtifactError::NotFound(format!("no regular file named {name:?} in the archive")))
}
