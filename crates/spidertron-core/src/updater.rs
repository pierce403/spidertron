//! Hardened user-level cross-platform self-updater for Spidertron
//! (Linux x86_64/ARM64, macOS ARM64/x86_64, Windows x86_64/ARM64).
//!
//! Trust & safety invariants:
//! - Queries only `pierce403/spidertron` latest stable release metadata over
//!   certificate-verifying HTTPS (`rustls` + `webpki-roots`), requiring HTTPS on
//!   every redirect hop (never using the proxy's insecure target TLS verifier).
//! - Accepts only strict numeric `vMAJOR.MINOR.PATCH` stable tags (no drafts,
//!   prereleases, equal versions, or downgrades) and constructs download URLs
//!   strictly from the validated tag and compile-time target platform (never
//!   trusting JSON-supplied URLs).
//! - Verifies exact 64-hex SHA-256 before decompressing or reading the archive.
//! - Parses strict POSIX ustar `.tar.gz` (Linux/macOS) or `.zip` (Windows) archives
//!   with bounded unpacked size and extracts only the exact three regular executable
//!   members (`spidertron`, `spidertrond`, `spidertron-desktop`, with `.exe` on
//!   Windows), rejecting symlinks, links, devices, extensions, and path traversal.
//! - Stages sibling temporary files, validates `--version` on every candidate,
//!   acquires an exclusive install lock, and replaces executables cleanly without
//!   shell or privilege elevation.

use crate::build_info;
use flate2::read::{DeflateDecoder, GzDecoder};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const API_LATEST_URL: &str = "https://api.github.com/repos/pierce403/spidertron/releases/latest";
pub const RELEASE_DOWNLOAD_BASE: &str = "https://github.com/pierce403/spidertron/releases/download";
pub const MARKER_FILE: &str = ".spidertron-auto-update";
pub const LOCK_FILE: &str = ".spidertron-update.lock";
pub const NO_AUTO_UPDATE_ENV: &str = "SPIDERTRON_NO_AUTO_UPDATE";
pub const BINARY_NAMES: [&str; 3] = ["spidertron", "spidertrond", "spidertron-desktop"];

pub const MAX_METADATA_BYTES: usize = 1024 * 1024;
pub const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_UNPACKED_BYTES: u64 = 256 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_REDIRECTS: usize = 8;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const TOTAL_DOWNLOAD_DEADLINE: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseTarget {
    pub id: &'static str,
    pub archive_ext: &'static str,
    pub exe_ext: &'static str,
}

impl ReleaseTarget {
    pub const LINUX_X86_64: Self = Self {
        id: "linux-x86_64",
        archive_ext: "tar.gz",
        exe_ext: "",
    };
    pub const LINUX_AARCH64: Self = Self {
        id: "linux-aarch64",
        archive_ext: "tar.gz",
        exe_ext: "",
    };
    pub const MACOS_AARCH64: Self = Self {
        id: "macos-aarch64",
        archive_ext: "tar.gz",
        exe_ext: "",
    };
    pub const MACOS_X86_64: Self = Self {
        id: "macos-x86_64",
        archive_ext: "tar.gz",
        exe_ext: "",
    };
    pub const WINDOWS_X86_64: Self = Self {
        id: "windows-x86_64",
        archive_ext: "zip",
        exe_ext: ".exe",
    };
    pub const WINDOWS_AARCH64: Self = Self {
        id: "windows-aarch64",
        archive_ext: "zip",
        exe_ext: ".exe",
    };

    pub fn asset_name(&self) -> String {
        format!("spidertron-{}.{}", self.id, self.archive_ext)
    }

    pub fn payload_dir(&self) -> String {
        format!("spidertron-{}", self.id)
    }

    pub fn binary_filename(&self, base: &str) -> String {
        format!("{base}{}", self.exe_ext)
    }

    pub fn binary_filenames(&self) -> [String; 3] {
        [
            self.binary_filename(BINARY_NAMES[0]),
            self.binary_filename(BINARY_NAMES[1]),
            self.binary_filename(BINARY_NAMES[2]),
        ]
    }
}

/// Compile-time release target matching this compiled executable.
pub const fn current_release_target() -> Option<ReleaseTarget> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return Some(ReleaseTarget::LINUX_X86_64);
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        return Some(ReleaseTarget::LINUX_AARCH64);
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        return Some(ReleaseTarget::MACOS_AARCH64);
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        return Some(ReleaseTarget::MACOS_X86_64);
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        return Some(ReleaseTarget::WINDOWS_X86_64);
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        return Some(ReleaseTarget::WINDOWS_AARCH64);
    }
    #[allow(unreachable_code)]
    None
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    Idle,
    Checking,
    Downloading,
    Verifying,
    UpToDate,
    UpdateAvailable,
    InstalledRestartRequired,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateStatusSnapshot {
    pub running_version: String,
    pub running_revision: String,
    pub running_compiled_utc: String,
    pub auto_update_enabled: bool,
    pub phase: UpdatePhase,
    pub latest_version: Option<String>,
    pub installed_version: Option<String>,
    pub received_bytes: usize,
    pub total_bytes: Option<usize>,
    pub message: String,
    pub last_checked_ms: Option<i64>,
}

impl UpdateStatusSnapshot {
    pub fn initial(auto_update_enabled: bool) -> Self {
        Self {
            running_version: build_info::VERSION.to_string(),
            running_revision: build_info::REVISION.to_string(),
            running_compiled_utc: build_info::COMPILED_UTC.to_string(),
            auto_update_enabled,
            phase: UpdatePhase::Idle,
            latest_version: None,
            installed_version: None,
            received_bytes: 0,
            total_bytes: None,
            message: if auto_update_enabled {
                "Automatic update checks enabled (.spidertron-auto-update marker present)."
                    .to_string()
            } else {
                "Automatic update checks disabled (no .spidertron-auto-update marker or opted out)."
                    .to_string()
            },
            last_checked_ms: None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum UpdateEvent {
    Status(&'static str),
    Download {
        received: usize,
        total: Option<usize>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum CheckOutcome {
    UpToDate {
        current_version: String,
    },
    UpdateAvailable {
        current_version: String,
        latest_version: String,
        tag: String,
    },
    AlreadyInstalledPendingRestart {
        running_version: String,
        installed_version: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ApplyOutcome {
    UpToDate {
        current_version: String,
    },
    Installed {
        previous_version: String,
        installed_version: String,
    },
    AlreadyInstalledPendingRestart {
        running_version: String,
        installed_version: String,
    },
}

/// True only for installs explicitly marked by `install.sh` and not opted out.
pub fn automatic_enabled(target_exe: &Path, cli_no_auto_update: bool) -> bool {
    if cli_no_auto_update {
        return false;
    }
    if let Some(val) = std::env::var_os(NO_AUTO_UPDATE_ENV) {
        let s = val.to_string_lossy();
        if !s.is_empty() && s != "0" {
            return false;
        }
    }
    target_exe.with_file_name(MARKER_FILE).is_file()
}

pub fn parse_stable_version(value: &str) -> Result<[u64; 3], String> {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 3
        || parts.iter().any(|p| {
            p.is_empty()
                || (p.len() > 1 && p.starts_with('0'))
                || !p.bytes().all(|c| c.is_ascii_digit())
        })
    {
        return Err("Expected a stable numeric major.minor.patch release version".into());
    }
    Ok([
        parts[0].parse().map_err(|_| "Version number overflow")?,
        parts[1].parse().map_err(|_| "Version number overflow")?,
        parts[2].parse().map_err(|_| "Version number overflow")?,
    ])
}

pub fn parse_release_tag(metadata_json: &[u8], current_version: &str) -> Result<Option<String>, String> {
    let data: serde_json::Value =
        serde_json::from_slice(metadata_json).map_err(|e| format!("Invalid release metadata: {e}"))?;
    if data["draft"] != false || data["prerelease"] != false {
        return Err("Latest release is not a published stable-channel build".into());
    }
    let tag = data["tag_name"]
        .as_str()
        .ok_or_else(|| "Release metadata missing tag_name".to_string())?;
    let latest_str = tag
        .strip_prefix('v')
        .ok_or_else(|| "Release tag must start with 'v'".to_string())?;
    let latest = parse_stable_version(latest_str)?;
    let current = parse_stable_version(current_version)?;
    Ok((latest > current).then(|| tag.to_owned()))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn verify_archive_checksum_for(
    archive: &[u8],
    checksum_bytes: &[u8],
    expected_asset_name: &str,
) -> Result<(), String> {
    let text = std::str::from_utf8(checksum_bytes)
        .map_err(|_| "Invalid UTF-8 in release checksum file".to_string())?;
    let fields: Vec<&str> = text.split_whitespace().collect();
    if fields.len() != 2
        || fields[1] != expected_asset_name
        || fields[0].len() != 64
        || !fields[0].bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err(format!(
            "Invalid release checksum file format (expected `<64-hex>  {expected_asset_name}`)"
        ));
    }
    if !sha256_hex(archive).eq_ignore_ascii_case(fields[0]) {
        return Err("Release SHA-256 mismatch; existing installation unchanged".into());
    }
    Ok(())
}

pub fn verify_archive_checksum(archive: &[u8], checksum_bytes: &[u8]) -> Result<(), String> {
    let target = current_release_target()
        .ok_or_else(|| "Unsupported target architecture for release checksum verification".to_string())?;
    verify_archive_checksum_for(archive, checksum_bytes, &target.asset_name())
}

fn parse_octal(bytes: &[u8]) -> Result<usize, String> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| "Invalid UTF-8 in tar octal field".to_string())?
        .trim_matches(['\0', ' ']);
    if s.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(s, 8).map_err(|_| "Invalid tar octal number".to_string())
}

/// Extract strictly the three expected Spidertron binaries from a verified gzipped POSIX ustar archive.
/// Rejects symlinks, hardlinks, devices, PAX/GNU extensions, duplicate/empty binaries, and gzip bombs.
pub fn extract_release_binaries_targz(
    archive: &[u8],
    target: ReleaseTarget,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut data = Vec::new();
    GzDecoder::new(archive)
        .take(MAX_UNPACKED_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("Failed to decompress release archive: {e}"))?;
    if data.len() as u64 > MAX_UNPACKED_BYTES {
        return Err(format!(
            "Release archive expands beyond {} MiB limit",
            MAX_UNPACKED_BYTES / (1024 * 1024)
        ));
    }

    let payload_dir = target.payload_dir();
    let expected_members: BTreeMap<String, String> = BINARY_NAMES
        .iter()
        .map(|base| {
            let bin = target.binary_filename(base);
            (format!("{payload_dir}/{bin}"), bin)
        })
        .collect();

    let mut extracted: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut offset = 0usize;
    let mut saw_end_marker = false;

    while offset + 512 <= data.len() {
        let header = &data[offset..offset + 512];
        if header.iter().all(|b| *b == 0) {
            if data[offset..].iter().any(|b| *b != 0) {
                return Err("Trailing non-zero data after tar end marker".into());
            }
            saw_end_marker = true;
            break;
        }
        let sum: usize = header
            .iter()
            .enumerate()
            .map(|(i, b)| if (148..156).contains(&i) { 32 } else { *b as usize })
            .sum();
        if parse_octal(&header[148..156])? != sum {
            return Err("Invalid tar header checksum".into());
        }
        let typeflag = header[156];
        if !matches!(typeflag, 0 | b'0' | b'5') {
            return Err("Unsupported archive member type (only regular files and directories allowed)".into());
        }
        let name = std::str::from_utf8(&header[..100])
            .map_err(|_| "Invalid UTF-8 in tar member name".to_string())?
            .trim_end_matches('\0');
        let size = parse_octal(&header[124..136])?;
        let start = offset + 512;
        let end = start
            .checked_add(size)
            .filter(|e| *e <= data.len())
            .ok_or_else(|| "Truncated release archive member".to_string())?;

        if let Some(bin_name) = expected_members.get(name) {
            if !header[345..500].iter().all(|b| *b == 0) {
                return Err("Unexpected ustar prefix on executable member".into());
            }
            if typeflag == b'5' || size == 0 || extracted.contains_key(bin_name) {
                return Err(format!("Invalid, empty, or duplicate executable: {bin_name}"));
            }
            extracted.insert(bin_name.clone(), data[start..end].to_vec());
        }

        let padded = size
            .checked_add(511)
            .map(|n| (n / 512) * 512)
            .ok_or_else(|| "Archive member size overflow".to_string())?;
        offset = start
            .checked_add(padded)
            .ok_or_else(|| "Archive offset overflow".to_string())?;
    }

    if !saw_end_marker {
        return Err("Missing tar end-of-archive marker".into());
    }
    for base in BINARY_NAMES {
        let bin = target.binary_filename(base);
        if !extracted.contains_key(&bin) {
            return Err(format!("Release archive missing required executable: {bin}"));
        }
    }
    Ok(extracted)
}

fn read_le_u16(b: &[u8], off: usize) -> Result<u16, String> {
    let slice = b
        .get(off..off + 2)
        .ok_or_else(|| "Truncated ZIP header".to_string())?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_le_u32(b: &[u8], off: usize) -> Result<u32, String> {
    let slice = b
        .get(off..off + 4)
        .ok_or_else(|| "Truncated ZIP header".to_string())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Extract strictly the three expected Spidertron binaries from a verified ZIP archive (Windows targets).
/// Pure-Rust implementation supporting Stored (0) and Deflate (8), rejecting encryption, symlinks,
/// path traversal, multi-disk ZIPs, duplicates, and decompression bombs.
pub fn extract_release_binaries_zip(
    archive: &[u8],
    target: ReleaseTarget,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if archive.len() < 22 {
        return Err("Truncated ZIP archive".into());
    }
    // Locate End of Central Directory (EOCD: 0x06054b50)
    let min_eocd = archive.len().saturating_sub(22 + 65535);
    let mut eocd_pos = None;
    for pos in (min_eocd..=archive.len() - 22).rev() {
        if &archive[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = read_le_u16(archive, pos + 20)? as usize;
            if pos + 22 + comment_len == archive.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
    }
    let eocd = eocd_pos.ok_or_else(|| "Missing ZIP End-of-Central-Directory record".to_string())?;
    let disk_num = read_le_u16(archive, eocd + 4)?;
    let cd_disk = read_le_u16(archive, eocd + 6)?;
    if disk_num != 0 || cd_disk != 0 {
        return Err("Multi-disk ZIP archives are not supported".into());
    }
    let entry_count = read_le_u16(archive, eocd + 10)? as usize;
    let cd_size = read_le_u32(archive, eocd + 12)? as usize;
    let cd_offset = read_le_u32(archive, eocd + 16)? as usize;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= eocd)
        .ok_or_else(|| "Invalid ZIP central directory bounds".to_string())?;

    let payload_dir = target.payload_dir();
    let expected_members: BTreeMap<String, String> = BINARY_NAMES
        .iter()
        .map(|base| {
            let bin = target.binary_filename(base);
            (format!("{payload_dir}/{bin}"), bin)
        })
        .collect();

    let mut extracted: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_unpacked: u64 = 0;
    let mut cur = cd_offset;

    for _ in 0..entry_count {
        if cur + 46 > cd_end || &archive[cur..cur + 4] != b"PK\x01\x02" {
            return Err("Corrupt ZIP central directory entry".into());
        }
        let flags = read_le_u16(archive, cur + 8)?;
        if flags & 0x0001 != 0 {
            return Err("Encrypted ZIP members are not allowed".into());
        }
        let method = read_le_u16(archive, cur + 10)?;
        let comp_size = read_le_u32(archive, cur + 20)? as usize;
        let uncomp_size = read_le_u32(archive, cur + 24)? as usize;
        let name_len = read_le_u16(archive, cur + 28)? as usize;
        let extra_len = read_le_u16(archive, cur + 30)? as usize;
        let comment_len = read_le_u16(archive, cur + 32)? as usize;
        let external_attrs = read_le_u32(archive, cur + 38)?;
        let local_off = read_le_u32(archive, cur + 42)? as usize;

        let name_end = cur + 46 + name_len;
        if name_end + extra_len + comment_len > cd_end {
            return Err("Truncated ZIP central directory metadata".into());
        }
        let name = std::str::from_utf8(&archive[cur + 46..name_end])
            .map_err(|_| "Invalid UTF-8 in ZIP member name".to_string())?;
        cur = name_end + extra_len + comment_len;

        // Reject Unix symlinks (mode 0o120000 in upper 16 bits of external attributes) and path traversal
        let unix_mode = (external_attrs >> 16) & 0o170000;
        if unix_mode == 0o120000 {
            return Err(format!("ZIP symlink member rejected: {name}"));
        }
        if name.starts_with('/') || name.starts_with('\\') || name.contains("..") {
            return Err(format!("ZIP path traversal member rejected: {name}"));
        }

        if let Some(bin_name) = expected_members.get(name) {
            if uncomp_size == 0 || extracted.contains_key(bin_name) {
                return Err(format!("Invalid, empty, or duplicate ZIP executable: {bin_name}"));
            }
            if total_unpacked.saturating_add(uncomp_size as u64) > MAX_UNPACKED_BYTES {
                return Err(format!(
                    "Release ZIP expands beyond {} MiB limit",
                    MAX_UNPACKED_BYTES / (1024 * 1024)
                ));
            }
            if local_off + 30 > cd_offset || &archive[local_off..local_off + 4] != b"PK\x03\x04" {
                return Err(format!("Invalid ZIP local file header for {bin_name}"));
            }
            let l_name_len = read_le_u16(archive, local_off + 26)? as usize;
            let l_extra_len = read_le_u16(archive, local_off + 28)? as usize;
            let data_start = local_off + 30 + l_name_len + l_extra_len;
            let data_end = data_start
                .checked_add(comp_size)
                .filter(|&e| e <= cd_offset)
                .ok_or_else(|| format!("Truncated ZIP data for {bin_name}"))?;
            let comp_bytes = &archive[data_start..data_end];

            let payload = match method {
                0 => {
                    if comp_size != uncomp_size {
                        return Err(format!("Mismatched stored ZIP size for {bin_name}"));
                    }
                    comp_bytes.to_vec()
                }
                8 => {
                    let budget = MAX_UNPACKED_BYTES - total_unpacked;
                    let mut dec = Vec::with_capacity(uncomp_size.min(4 * 1024 * 1024));
                    DeflateDecoder::new(comp_bytes)
                        .take(budget + 1)
                        .read_to_end(&mut dec)
                        .map_err(|e| format!("ZIP deflate error for {bin_name}: {e}"))?;
                    if dec.len() as u64 > budget {
                        return Err(format!(
                            "Release ZIP expands beyond {} MiB limit",
                            MAX_UNPACKED_BYTES / (1024 * 1024)
                        ));
                    }
                    if dec.len() != uncomp_size {
                        return Err(format!("ZIP decompressed size mismatch for {bin_name}"));
                    }
                    dec
                }
                other => {
                    return Err(format!(
                        "Unsupported ZIP compression method {other} for {bin_name}"
                    ));
                }
            };
            total_unpacked += payload.len() as u64;
            extracted.insert(bin_name.clone(), payload);
        }
    }

    for base in BINARY_NAMES {
        let bin = target.binary_filename(base);
        if !extracted.contains_key(&bin) {
            return Err(format!("Release ZIP missing required executable: {bin}"));
        }
    }
    Ok(extracted)
}

pub fn extract_release_binaries_for(
    archive: &[u8],
    target: ReleaseTarget,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if target.archive_ext == "zip" {
        extract_release_binaries_zip(archive, target)
    } else {
        extract_release_binaries_targz(archive, target)
    }
}

pub fn extract_release_binaries(archive: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let target = current_release_target()
        .ok_or_else(|| "Unsupported target architecture for release extraction".to_string())?;
    extract_release_binaries_for(archive, target)
}

struct ParsedHttpsUrl {
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_https_url(url: &str) -> Result<ParsedHttpsUrl, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "Only https:// URLs are permitted for release updates".to_string())?;
    if rest.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("Invalid control or whitespace byte in release URL".into());
    }
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("Invalid host authority in release URL".into());
    }
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let port: u16 = p
            .parse()
            .map_err(|_| "Invalid port in release URL".to_string())?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443)
    };
    if host.is_empty() {
        return Err("Empty host in release URL".into());
    }
    Ok(ParsedHttpsUrl {
        host,
        port,
        path_and_query,
    })
}

fn resolve_redirect_url(current: &ParsedHttpsUrl, location: &str) -> Result<String, String> {
    let loc = location.trim();
    if loc.starts_with("https://") {
        return Ok(loc.to_string());
    }
    if loc.starts_with('/') {
        let host_port = if current.port == 443 {
            current.host.clone()
        } else {
            format!("{}:{}", current.host, current.port)
        };
        return Ok(format!("https://{host_port}{loc}"));
    }
    Err("Release redirect must stay on https://".into())
}

fn build_verified_tls_config() -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS protocol config error: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(config))
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn fetch_https_with_progress(
    initial_url: &str,
    accept: &str,
    max_bytes: usize,
    on_progress: &mut dyn FnMut(usize, Option<usize>),
) -> Result<HttpResponse, String> {
    let tls_config = build_verified_tls_config()?;
    let deadline = Instant::now() + TOTAL_DOWNLOAD_DEADLINE;
    let mut url = initial_url.to_string();

    for hop in 0..=MAX_REDIRECTS {
        if Instant::now() >= deadline {
            return Err("Release download timed out".into());
        }
        let parsed = parse_https_url(&url)?;
        let addrs: Vec<_> = (parsed.host.as_str(), parsed.port)
            .to_socket_addrs()
            .map_err(|e| format!("DNS resolution failed for {}: {e}", parsed.host))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("No IP addresses resolved for {}", parsed.host));
        }

        let mut tcp = None;
        let mut last_err = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
                Ok(s) => {
                    tcp = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp = tcp.ok_or_else(|| {
            format!(
                "Failed to connect to {}:{}: {}",
                parsed.host,
                parsed.port,
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "connect error".into())
            )
        })?;
        let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));

        let server_name = ServerName::try_from(parsed.host.clone())
            .map_err(|_| format!("Invalid TLS server name: {}", parsed.host))?;
        let conn = ClientConnection::new(Arc::clone(&tls_config), server_name)
            .map_err(|e| format!("TLS connection init error: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);

        let host_header = if parsed.port == 443 {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: spidertron/{}\r\nAccept: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            parsed.path_and_query,
            host_header,
            build_info::VERSION,
            accept,
        );
        tls.write_all(req.as_bytes())
            .map_err(|e| format!("Failed writing HTTPS request: {e}"))?;
        tls.flush()
            .map_err(|e| format!("Failed flushing HTTPS request: {e}"))?;

        let mut reader = BufReader::new(tls);
        let mut header_bytes = 0usize;
        let mut status_line = String::new();
        let n = reader
            .read_line(&mut status_line)
            .map_err(|e| format!("Failed reading HTTPS status line: {e}"))?;
        if n == 0 {
            return Err("Release server closed connection before status line".into());
        }
        header_bytes += n;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| format!("Malformed HTTP status line: {}", status_line.trim()))?;

        let mut location: Option<String> = None;
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;

        loop {
            let mut line = String::new();
            let read_n = reader
                .read_line(&mut line)
                .map_err(|e| format!("Failed reading HTTPS header: {e}"))?;
            if read_n == 0 {
                return Err("Unexpected EOF while reading HTTPS headers".into());
            }
            header_bytes += read_n;
            if header_bytes > MAX_HEADER_BYTES {
                return Err("HTTPS response headers exceeded 64 KiB limit".into());
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("location") {
                    location = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("content-length") {
                    if let Ok(len) = val.parse::<usize>() {
                        content_length = Some(len);
                    }
                } else if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
            }
        }

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECTS {
                return Err("Too many HTTPS redirects while fetching release".into());
            }
            let loc = location
                .ok_or_else(|| format!("Redirect HTTP {status} missing Location header"))?;
            url = resolve_redirect_url(&parsed, &loc)?;
            continue;
        }

        if let Some(len) = content_length {
            if len > max_bytes {
                return Err(format!(
                    "Release response size ({len} bytes) exceeds {max_bytes} byte limit"
                ));
            }
        }

        let report_progress = status == 200;
        let mut body = Vec::new();
        if is_chunked {
            read_chunked_body(&mut reader, max_bytes, deadline, &mut body, |received| {
                if report_progress {
                    on_progress(received, None);
                }
            })?;
        } else if let Some(expected_len) = content_length {
            read_exact_bounded(
                &mut reader,
                expected_len,
                deadline,
                &mut body,
                |received| {
                    if report_progress {
                        on_progress(received, Some(expected_len));
                    }
                },
            )?;
        } else {
            read_until_eof_bounded(&mut reader, max_bytes, deadline, &mut body, |received| {
                if report_progress {
                    on_progress(received, None);
                }
            })?;
        }

        return Ok(HttpResponse { status, body });
    }

    Err("Exceeded maximum HTTPS redirect count".into())
}

fn read_exact_bounded<R: Read>(
    reader: &mut R,
    expected_len: usize,
    deadline: Instant,
    out: &mut Vec<u8>,
    mut on_progress: impl FnMut(usize),
) -> Result<(), String> {
    out.reserve(expected_len.min(1024 * 1024));
    let mut buf = [0u8; 32 * 1024];
    let mut remaining = expected_len;
    while remaining > 0 {
        if Instant::now() >= deadline {
            return Err("Release download timed out".into());
        }
        let to_read = remaining.min(buf.len());
        let n = reader
            .read(&mut buf[..to_read])
            .map_err(|e| format!("Failed reading HTTPS body: {e}"))?;
        if n == 0 {
            return Err("Truncated HTTPS response body".into());
        }
        out.extend_from_slice(&buf[..n]);
        remaining -= n;
        on_progress(out.len());
    }
    Ok(())
}

fn read_until_eof_bounded<R: Read>(
    reader: &mut R,
    max_bytes: usize,
    deadline: Instant,
    out: &mut Vec<u8>,
    mut on_progress: impl FnMut(usize),
) -> Result<(), String> {
    let mut buf = [0u8; 32 * 1024];
    loop {
        if Instant::now() >= deadline {
            return Err("Release download timed out".into());
        }
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("Failed reading HTTPS body: {e}"))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(format!("Release response exceeded {max_bytes} byte limit"));
        }
        out.extend_from_slice(&buf[..n]);
        on_progress(out.len());
    }
    Ok(())
}

fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    deadline: Instant,
    out: &mut Vec<u8>,
    mut on_progress: impl FnMut(usize),
) -> Result<(), String> {
    loop {
        if Instant::now() >= deadline {
            return Err("Release download timed out".into());
        }
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|e| format!("Failed reading chunk size: {e}"))?;
        if n == 0 {
            return Err("Unexpected EOF in chunked HTTPS body".into());
        }
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("Malformed chunk size: {hex_part}"))?;
        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > max_bytes {
            return Err(format!("Chunked response exceeded {max_bytes} byte limit"));
        }
        let mut remaining = chunk_size;
        let mut buf = [0u8; 32 * 1024];
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            let r = reader
                .read(&mut buf[..to_read])
                .map_err(|e| format!("Failed reading chunk payload: {e}"))?;
            if r == 0 {
                return Err("Truncated chunked HTTPS body".into());
            }
            out.extend_from_slice(&buf[..r]);
            remaining -= r;
            on_progress(out.len());
        }
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("Missing chunk terminator CRLF: {e}"))?;
        if &crlf != b"\r\n" {
            return Err("Malformed chunk terminator".into());
        }
    }
    Ok(())
}

#[cfg(unix)]
mod unix_install {
    use super::*;
    use std::fs::{self, File, OpenOptions};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::process::{Command, Stdio};
    use std::thread;

    struct PendingFile(PathBuf);
    impl Drop for PendingFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    pub fn acquire_update_lock(install_dir: &Path) -> Result<File, String> {
        let lock_path = install_dir.join(LOCK_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)
            .map_err(|e| format!("Failed opening update lock {}: {e}", lock_path.display()))?;
        // SAFETY: flock operates strictly on this owned descriptor; dropping the
        // File releases the lock automatically even if the process exits abruptly.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("Another Spidertron process is currently updating; try again shortly".into());
        }
        Ok(file)
    }

    pub fn run_binary_version_check(path: &Path) -> Result<String, String> {
        let out_path = path.with_extension(format!("check.{}", std::process::id()));
        let output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&out_path)
            .map_err(|e| format!("Failed creating selftest capture file: {e}"))?;
        let _cleanup = PendingFile(out_path.clone());

        let mut child = Command::new(path)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(output)
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed executing {} --version: {e}", path.display()))?;

        let deadline = Instant::now() + Duration::from_secs(25);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "Binary validation timed out or failed for {}: {result:?}",
                        path.display()
                    ));
                }
            }
        };
        if !status.success() {
            return Err(format!(
                "Candidate binary {} failed --version; existing installation unchanged",
                path.display()
            ));
        }

        let mut value = String::new();
        File::open(&out_path)
            .map_err(|e| format!("Failed reading selftest output: {e}"))?
            .take(128)
            .read_to_string(&mut value)
            .map_err(|e| format!("Failed decoding selftest output: {e}"))?;
        Ok(value.trim().to_string())
    }

    pub fn read_installed_version(target_exe: &Path) -> Result<String, String> {
        let bin_name = target_exe
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|n| BINARY_NAMES.contains(n))
            .ok_or_else(|| {
                format!(
                    "Self-update target must be one of {:?}; got {}",
                    BINARY_NAMES,
                    target_exe.display()
                )
            })?;
        let raw = run_binary_version_check(target_exe)?;
        let prefix = format!("{bin_name} ");
        let ver = raw.strip_prefix(&prefix).ok_or_else(|| {
            format!("Cannot parse installed version from `{raw}` (expected `{prefix}<ver>`)")
        })?;
        parse_stable_version(ver)?;
        Ok(ver.to_string())
    }

    /// Verify checksum, extract all 3 executables, stage & validate `--version` on all 3,
    /// verify ownership and inode stability, and atomically rename them into `install_dir`.
    pub fn install_archive_into_dir(
        install_dir: &Path,
        archive: &[u8],
        checksum: &[u8],
        expected_version: &str,
        target: ReleaseTarget,
    ) -> Result<(), String> {
        parse_stable_version(expected_version)?;
        // SAFETY: geteuid has no arguments or memory accesses.
        let euid = unsafe { libc::geteuid() };

        // Snapshot all pre-existing binaries in install_dir and verify user ownership + regular file.
        let mut before_inodes: BTreeMap<&str, Option<(u64, u64)>> = BTreeMap::new();
        for bin in BINARY_NAMES {
            let path = install_dir.join(bin);
            match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    if !meta.is_file() || meta.uid() != euid {
                        return Err(format!(
                            "Self-update requires user-owned regular executables ({}); use install.sh without sudo",
                            path.display()
                        ));
                    }
                    before_inodes.insert(bin, Some((meta.dev(), meta.ino())));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    before_inodes.insert(bin, None);
                }
                Err(e) => {
                    return Err(format!("Cannot inspect {}: {e}", path.display()));
                }
            }
        }

        verify_archive_checksum_for(archive, checksum, &target.asset_name())?;
        let extracted = extract_release_binaries_for(archive, target)?;

        let pid = std::process::id();
        let mut staged: Vec<(&str, PendingFile)> = Vec::with_capacity(BINARY_NAMES.len());

        // Stage all three binaries into sibling temporary files and validate every single one
        // BEFORE renaming any target binary.
        for bin in BINARY_NAMES {
            let bytes = extracted
                .get(bin)
                .ok_or_else(|| format!("Missing extracted binary {bin}"))?;
            let tmp_path = install_dir.join(format!(".spidertron-update-{pid}-{bin}"));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .open(&tmp_path)
                .map_err(|e| format!("Failed staging {}: {e}", tmp_path.display()))?;
            let pending = PendingFile(tmp_path);
            file.write_all(bytes)
                .map_err(|e| format!("Failed writing staged {bin}: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("Failed syncing staged {bin}: {e}"))?;
            drop(file);

            let reported = run_binary_version_check(&pending.0)?;
            let want = format!("{bin} {expected_version}");
            if reported != want {
                return Err(format!(
                    "Staged {bin} reported `{reported}` instead of `{want}`; installation unchanged"
                ));
            }
            staged.push((bin, pending));
        }

        // Recheck pre-existing (dev, ino) before renaming to detect concurrent tampering/modification.
        for bin in BINARY_NAMES {
            let path = install_dir.join(bin);
            let prev = before_inodes.get(bin).copied().flatten();
            match (prev, fs::symlink_metadata(&path)) {
                (Some((d0, i0)), Ok(now)) => {
                    if !now.is_file() || now.uid() != euid || (now.dev(), now.ino()) != (d0, i0) {
                        return Err(format!(
                            "Installation changed concurrently ({}); aborting update",
                            path.display()
                        ));
                    }
                }
                (None, Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => {
                    return Err(format!(
                        "Installation state changed concurrently ({}); aborting update",
                        path.display()
                    ));
                }
            }
        }

        // All candidates validated and inodes confirmed unchanged — promote atomically.
        for (bin, pending) in &staged {
            fs::set_permissions(&pending.0, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("Failed setting executable mode on {bin}: {e}"))?;
            let target_path = install_dir.join(bin);
            fs::rename(&pending.0, &target_path)
                .map_err(|e| format!("Failed atomically replacing {}: {e}", target_path.display()))?;
        }

        Ok(())
    }
}

#[cfg(windows)]
mod windows_install {
    use super::*;
    use std::fs::{self, File, OpenOptions};
    use std::process::{Command, Stdio};
    use std::thread;

    pub struct LockGuard(PathBuf);
    impl Drop for LockGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    struct PendingFile(PathBuf);
    impl Drop for PendingFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    pub fn acquire_update_lock(install_dir: &Path) -> Result<LockGuard, String> {
        let lock_path = install_dir.join(LOCK_FILE);
        // Clear stale lockfiles older than 10 minutes left behind by an abrupt crash.
        if let Ok(meta) = fs::metadata(&lock_path) {
            if let Ok(modified) = meta.modified() {
                if modified.elapsed().unwrap_or(Duration::ZERO) > Duration::from_secs(600) {
                    let _ = fs::remove_file(&lock_path);
                }
            }
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|_| {
                "Another Spidertron process is currently updating; try again shortly".to_string()
            })?;
        Ok(LockGuard(lock_path))
    }

    fn cleanup_old_binaries(install_dir: &Path) {
        if let Ok(entries) = fs::read_dir(install_dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.starts_with(".spidertron-old-") {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
        }
    }

    pub fn run_binary_version_check(path: &Path) -> Result<String, String> {
        let out_path = path.with_extension(format!("check.{}.txt", std::process::id()));
        let output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out_path)
            .map_err(|e| format!("Failed creating selftest capture file: {e}"))?;
        let _cleanup = PendingFile(out_path.clone());

        let mut child = Command::new(path)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(output)
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed executing {} --version: {e}", path.display()))?;

        let deadline = Instant::now() + Duration::from_secs(25);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "Binary validation timed out or failed for {}: {result:?}",
                        path.display()
                    ));
                }
            }
        };
        if !status.success() {
            return Err(format!(
                "Candidate binary {} failed --version; existing installation unchanged",
                path.display()
            ));
        }

        let mut value = String::new();
        File::open(&out_path)
            .map_err(|e| format!("Failed reading selftest output: {e}"))?
            .take(128)
            .read_to_string(&mut value)
            .map_err(|e| format!("Failed decoding selftest output: {e}"))?;
        Ok(value.trim().to_string())
    }

    pub fn read_installed_version(target_exe: &Path) -> Result<String, String> {
        let stem = target_exe
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|n| BINARY_NAMES.contains(n))
            .ok_or_else(|| {
                format!(
                    "Self-update target must be one of {:?}; got {}",
                    BINARY_NAMES,
                    target_exe.display()
                )
            })?;
        let raw = run_binary_version_check(target_exe)?;
        let prefix = format!("{stem} ");
        let ver = raw.strip_prefix(&prefix).ok_or_else(|| {
            format!("Cannot parse installed version from `{raw}` (expected `{prefix}<ver>`)")
        })?;
        parse_stable_version(ver)?;
        Ok(ver.to_string())
    }

    pub fn install_archive_into_dir(
        install_dir: &Path,
        archive: &[u8],
        checksum: &[u8],
        expected_version: &str,
        target: ReleaseTarget,
    ) -> Result<(), String> {
        parse_stable_version(expected_version)?;
        cleanup_old_binaries(install_dir);

        verify_archive_checksum_for(archive, checksum, &target.asset_name())?;
        let extracted = extract_release_binaries_for(archive, target)?;

        let pid = std::process::id();
        let nonce_full = crate::attribution::new_id();
        let nonce = &nonce_full[..8.min(nonce_full.len())];
        let mut staged: Vec<(&str, String, PendingFile)> = Vec::with_capacity(BINARY_NAMES.len());

        // Stage all three .exe binaries into sibling files (retaining .exe suffix for CreateProcess)
        // and validate `--version` on all three BEFORE swapping any target binary.
        for base in BINARY_NAMES {
            let filename = target.binary_filename(base);
            let bytes = extracted
                .get(&filename)
                .ok_or_else(|| format!("Missing extracted binary {filename}"))?;
            let tmp_path = install_dir.join(format!(".spidertron-update-{pid}-{nonce}-{filename}"));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| format!("Failed staging {}: {e}", tmp_path.display()))?;
            let pending = PendingFile(tmp_path);
            file.write_all(bytes)
                .map_err(|e| format!("Failed writing staged {filename}: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("Failed syncing staged {filename}: {e}"))?;
            drop(file);

            let reported = run_binary_version_check(&pending.0)?;
            let want = format!("{base} {expected_version}");
            if reported != want {
                return Err(format!(
                    "Staged {filename} reported `{reported}` instead of `{want}`; installation unchanged"
                ));
            }
            staged.push((base, filename, pending));
        }

        // Rename existing executables aside (Windows allows renaming a running .exe) and move staged ones in.
        let mut moved_old: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut moved_new: Vec<(PathBuf, PathBuf)> = Vec::new();

        for (_base, filename, pending) in &staged {
            let dest = install_dir.join(filename);
            if dest.exists() {
                let old = install_dir.join(format!(".spidertron-old-{pid}-{nonce}-{filename}"));
                if let Err(e) = fs::rename(&dest, &old) {
                    // Roll back any already-swapped binaries
                    for (new_dest, staged_src) in moved_new.iter().rev() {
                        let _ = fs::rename(new_dest, staged_src);
                    }
                    for (orig_dest, backup) in moved_old.iter().rev() {
                        let _ = fs::rename(backup, orig_dest);
                    }
                    return Err(format!("Failed moving existing {}: {e}", dest.display()));
                }
                moved_old.push((dest.clone(), old));
            }
            if let Err(e) = fs::rename(&pending.0, &dest) {
                for (new_dest, staged_src) in moved_new.iter().rev() {
                    let _ = fs::rename(new_dest, staged_src);
                }
                for (orig_dest, backup) in moved_old.iter().rev() {
                    let _ = fs::rename(backup, orig_dest);
                }
                return Err(format!("Failed replacing {}: {e}", dest.display()));
            }
            moved_new.push((dest, pending.0.clone()));
        }

        // Best-effort cleanup of renamed previous executables (running ones are cleaned up on next update).
        for (_, old_path) in moved_old {
            let _ = fs::remove_file(old_path);
        }

        Ok(())
    }
}

/// Check for a newer stable GitHub release without modifying binaries on disk.
pub fn check_for_updates(target_exe: &Path) -> Result<CheckOutcome, String> {
    let _target = current_release_target().ok_or_else(|| {
        "Built-in self-updater is not configured for this OS/architecture".to_string()
    })?;
    let install_dir = target_exe
        .parent()
        .ok_or_else(|| "Cannot determine installation directory".to_string())?;

    #[cfg(unix)]
    let (_lock, installed_version) = {
        let lock = unix_install::acquire_update_lock(install_dir)?;
        let ver = unix_install::read_installed_version(target_exe)?;
        (lock, ver)
    };
    #[cfg(windows)]
    let (_lock, installed_version) = {
        let lock = windows_install::acquire_update_lock(install_dir)?;
        let ver = windows_install::read_installed_version(target_exe)?;
        (lock, ver)
    };
    #[cfg(not(any(unix, windows)))]
    {
        let _ = install_dir;
        return Err("Built-in self-updater requires Unix or Windows".into());
    }

    if parse_stable_version(&installed_version)? > parse_stable_version(build_info::VERSION)? {
        return Ok(CheckOutcome::AlreadyInstalledPendingRestart {
            running_version: build_info::VERSION.to_string(),
            installed_version,
        });
    }

    let resp = fetch_https_with_progress(
        API_LATEST_URL,
        "application/vnd.github+json",
        MAX_METADATA_BYTES,
        &mut |_, _| {},
    )?;
    if resp.status != 200 {
        return Err(format!(
            "GitHub releases API returned HTTP {} (shared-IP rate limit or network error)",
            resp.status
        ));
    }

    match parse_release_tag(&resp.body, &installed_version)? {
        Some(tag) => {
            let latest_version = tag.trim_start_matches('v').to_string();
            Ok(CheckOutcome::UpdateAvailable {
                current_version: installed_version,
                latest_version,
                tag,
            })
        }
        None => Ok(CheckOutcome::UpToDate {
            current_version: installed_version,
        }),
    }
}

/// Check GitHub for a newer stable release, verify SHA-256, selftest all 3 binaries, and install atomically.
pub fn apply_update_with_progress(
    target_exe: &Path,
    report: &mut dyn FnMut(UpdateEvent),
) -> Result<ApplyOutcome, String> {
    let target = current_release_target().ok_or_else(|| {
        "Built-in self-updater is not configured for this OS/architecture".to_string()
    })?;
    let install_dir = target_exe
        .parent()
        .ok_or_else(|| "Cannot determine installation directory".to_string())?;

    #[cfg(unix)]
    let (_lock, installed_version) = {
        let lock = unix_install::acquire_update_lock(install_dir)?;
        let ver = unix_install::read_installed_version(target_exe)?;
        (lock, ver)
    };
    #[cfg(windows)]
    let (_lock, installed_version) = {
        let lock = windows_install::acquire_update_lock(install_dir)?;
        let ver = windows_install::read_installed_version(target_exe)?;
        (lock, ver)
    };
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (install_dir, report);
        return Err("Built-in self-updater requires Unix or Windows".into());
    }

    if parse_stable_version(&installed_version)? > parse_stable_version(build_info::VERSION)? {
        return Ok(ApplyOutcome::AlreadyInstalledPendingRestart {
            running_version: build_info::VERSION.to_string(),
            installed_version,
        });
    }

    report(UpdateEvent::Status("Checking GitHub releases..."));
    let meta = fetch_https_with_progress(
        API_LATEST_URL,
        "application/vnd.github+json",
        MAX_METADATA_BYTES,
        &mut |_, _| {},
    )?;
    if meta.status != 200 {
        return Err(format!(
            "GitHub releases API returned HTTP {} (shared-IP rate limit or network error)",
            meta.status
        ));
    }

    let Some(tag) = parse_release_tag(&meta.body, &installed_version)? else {
        return Ok(ApplyOutcome::UpToDate {
            current_version: installed_version,
        });
    };
    let expected_version = tag.trim_start_matches('v').to_string();
    let asset_url = format!("{RELEASE_DOWNLOAD_BASE}/{tag}/{}", target.asset_name());
    let checksum_url = format!("{asset_url}.sha256");

    report(UpdateEvent::Status("Fetching release checksum..."));
    let checksum_resp = fetch_https_with_progress(
        &checksum_url,
        "application/octet-stream",
        MAX_METADATA_BYTES,
        &mut |_, _| {},
    )?;
    if checksum_resp.status != 200 {
        return Err(format!(
            "Release checksum server returned HTTP {}",
            checksum_resp.status
        ));
    }

    report(UpdateEvent::Status("Downloading release archive..."));
    let mut last_tick: Option<Instant> = None;
    let archive_resp = fetch_https_with_progress(
        &asset_url,
        "application/octet-stream",
        MAX_ARCHIVE_BYTES,
        &mut |received, total| {
            let now = Instant::now();
            if last_tick
                .map(|t| now.duration_since(t) >= Duration::from_millis(100))
                .unwrap_or(true)
                || total == Some(received)
            {
                report(UpdateEvent::Download { received, total });
                last_tick = Some(now);
            }
        },
    )?;
    if archive_resp.status != 200 {
        return Err(format!(
            "Release download server returned HTTP {}",
            archive_resp.status
        ));
    }

    report(UpdateEvent::Status(
        "Verifying SHA-256, selftesting binaries, and installing...",
    ));
    #[cfg(unix)]
    unix_install::install_archive_into_dir(
        install_dir,
        &archive_resp.body,
        &checksum_resp.body,
        &expected_version,
        target,
    )?;
    #[cfg(windows)]
    windows_install::install_archive_into_dir(
        install_dir,
        &archive_resp.body,
        &checksum_resp.body,
        &expected_version,
        target,
    )?;

    Ok(ApplyOutcome::Installed {
        previous_version: installed_version,
        installed_version: expected_version,
    })
}

pub fn apply_update(target_exe: &Path) -> Result<ApplyOutcome, String> {
    apply_update_with_progress(target_exe, &mut |_| {})
}

/// Remove any prior `--wait-pid <PID>` / `--wait-pid=<PID>` flags before spawning a restarted child
/// so repeated restarts do not accumulate stale PID arguments.
pub fn filter_restart_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--wait-pid" {
            skip_next = true;
            continue;
        }
        if arg.starts_with("--wait-pid=") {
            continue;
        }
        out.push(arg.clone());
    }
    out
}

/// Resolve the on-disk executable path to launch on self-restart.
/// Prefers the path captured at startup (before an in-place upgrade could unlink or rename-aside
/// the running binary) and falls back to `std::env::current_exe()` with Linux's ` (deleted)`
/// suffix stripped.
pub fn resolve_restart_executable(launch_exe: Option<&Path>) -> Result<PathBuf, String> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = launch_exe {
        candidates.push(p.to_path_buf());
    }
    if let Ok(cur) = std::env::current_exe() {
        let s = cur.to_string_lossy();
        if let Some(stripped) = s.strip_suffix(" (deleted)") {
            candidates.push(PathBuf::from(stripped));
        }
        candidates.push(cur);
    }

    for candidate in candidates {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err("Cannot locate installed Spidertron executable on disk for restart".into())
}

/// Wait up to `timeout` for a previous Spidertron process (`old_pid`) to exit completely
/// before rebinding ports or registering single-instance desktop handles during restart.
pub fn wait_for_pid_exit(old_pid: u32, timeout: Duration) {
    if old_pid == 0 || old_pid == std::process::id() {
        return;
    }

    #[cfg(unix)]
    {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            // SAFETY: kill(pid, 0) checks process existence without delivering a signal.
            let rc = unsafe { libc::kill(old_pid as libc::pid_t, 0) };
            if rc != 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::ESRCH) || err == Some(libc::EPERM) {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }

    #[cfg(windows)]
    {
        const SYNCHRONIZE: u32 = 0x0010_0000;
        extern "system" {
            fn OpenProcess(
                dw_desired_access: u32,
                b_inherit_handle: i32,
                dw_process_id: u32,
            ) -> *mut std::ffi::c_void;
            fn WaitForSingleObject(h_handle: *mut std::ffi::c_void, dw_milliseconds: u32) -> u32;
            fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
        }
        // SAFETY: Standard Win32 synchronization APIs on a validated non-zero handle.
        unsafe {
            let handle = OpenProcess(SYNCHRONIZE, 0, old_pid);
            if !handle.is_null() {
                let wait_ms = timeout.as_millis().min(u32::MAX as u128) as u32;
                let _ = WaitForSingleObject(handle, wait_ms);
                let _ = CloseHandle(handle);
            }
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = timeout;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::fs;

    fn make_tar_header(name: &str, size: usize, typeflag: u8) -> [u8; 512] {
        let mut h = [0u8; 512];
        let name_bytes = name.as_bytes();
        h[..name_bytes.len()].copy_from_slice(name_bytes);
        h[100..108].copy_from_slice(b"0000755\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{size:011o}\0");
        h[124..136].copy_from_slice(size_oct.as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].copy_from_slice(b"        ");
        h[156] = typeflag;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: usize = h.iter().map(|b| *b as usize).sum();
        let sum_oct = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(sum_oct.as_bytes());
        h
    }

    fn build_synthetic_targz(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, typeflag, content) in entries {
            tar.extend_from_slice(&make_tar_header(name, content.len(), *typeflag));
            tar.extend_from_slice(content);
            let rem = content.len() % 512;
            if rem != 0 {
                tar.resize(tar.len() + (512 - rem), 0);
            }
        }
        tar.resize(tar.len() + 1024, 0);
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&tar).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn version_and_release_tag_rules() {
        assert_eq!(parse_stable_version("0.1.0").unwrap(), [0, 1, 0]);
        assert_eq!(parse_stable_version("1.12.34").unwrap(), [1, 12, 34]);
        assert!(parse_stable_version("01.0.0").is_err());
        assert!(parse_stable_version("1.0.0-rc1").is_err());
        assert!(parse_stable_version("1.0").is_err());
        assert!(parse_stable_version("v1.0.0").is_err());

        let newer = br#"{"draft":false,"prerelease":false,"tag_name":"v0.2.0"}"#;
        assert_eq!(parse_release_tag(newer, "0.1.0").unwrap(), Some("v0.2.0".into()));

        let same = br#"{"draft":false,"prerelease":false,"tag_name":"v0.1.0"}"#;
        assert_eq!(parse_release_tag(same, "0.1.0").unwrap(), None);

        let downgrade = br#"{"draft":false,"prerelease":false,"tag_name":"v0.0.9"}"#;
        assert_eq!(parse_release_tag(downgrade, "0.1.0").unwrap(), None);

        let draft = br#"{"draft":true,"prerelease":false,"tag_name":"v0.2.0"}"#;
        assert!(parse_release_tag(draft, "0.1.0").is_err());

        let pre = br#"{"draft":false,"prerelease":true,"tag_name":"v0.2.0"}"#;
        assert!(parse_release_tag(pre, "0.1.0").is_err());
    }

    #[test]
    fn https_url_and_redirect_enforcement() {
        let p = parse_https_url(API_LATEST_URL).unwrap();
        assert_eq!(p.host, "api.github.com");
        assert_eq!(p.port, 443);
        assert!(parse_https_url("http://api.github.com/repos/pierce403/spidertron").is_err());
        assert!(parse_https_url("https://user@example.com/a").is_err());
        assert!(parse_https_url("https://example.com/a\r\nX-Bad: 1").is_err());

        assert_eq!(
            resolve_redirect_url(&p, "/new/path").unwrap(),
            "https://api.github.com/new/path"
        );
        assert!(resolve_redirect_url(&p, "http://evil.example/file").is_err());
    }

    fn build_synthetic_zip(entries: &[(&str, u16, u32, &[u8])]) -> Vec<u8> {
        use flate2::write::DeflateEncoder;

        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, method, ext_attrs, raw_content) in entries {
            let local_off = out.len() as u32;
            let comp: Vec<u8> = if method == 8 {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(raw_content).unwrap();
                enc.finish().unwrap()
            } else {
                raw_content.to_vec()
            };
            let name_bytes = name.as_bytes();
            // Local file header
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32
            out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            out.extend_from_slice(&(raw_content.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&comp);

            // Central directory header
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // version made by (Unix)
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(raw_content.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk
            cd.extend_from_slice(&0u16.to_le_bytes()); // int attrs
            cd.extend_from_slice(&ext_attrs.to_le_bytes());
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }
        let cd_off = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        // EOCD
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn checksum_and_ustar_hardening() {
        for target in [
            ReleaseTarget::LINUX_X86_64,
            ReleaseTarget::LINUX_AARCH64,
            ReleaseTarget::MACOS_AARCH64,
            ReleaseTarget::MACOS_X86_64,
        ] {
            let dir = target.payload_dir();
            let asset = target.asset_name();
            let d_entry = format!("{dir}/");
            let b1 = format!("{dir}/spidertron");
            let b2 = format!("{dir}/spidertrond");
            let b3 = format!("{dir}/spidertron-desktop");
            let archive = build_synthetic_targz(&[
                (&d_entry, b'5', b""),
                (&b1, b'0', b"#!/bin/sh\necho spidertron 0.2.0\n"),
                (&b2, b'0', b"#!/bin/sh\necho spidertrond 0.2.0\n"),
                (&b3, b'0', b"#!/bin/sh\necho spidertron-desktop 0.2.0\n"),
            ]);
            let good_sha = format!("{}  {asset}\n", sha256_hex(&archive));
            verify_archive_checksum_for(&archive, good_sha.as_bytes(), &asset).unwrap();

            let bad_sha = format!("{}  {asset}\n", "0".repeat(64));
            assert!(verify_archive_checksum_for(&archive, bad_sha.as_bytes(), &asset).is_err());

            let wrong_name = format!("{}  other.tar.gz\n", sha256_hex(&archive));
            assert!(verify_archive_checksum_for(&archive, wrong_name.as_bytes(), &asset).is_err());

            let bins = extract_release_binaries_for(&archive, target).unwrap();
            assert_eq!(bins.len(), 3);
        }

        // Symlink member must be rejected!
        let symlink_archive = build_synthetic_targz(&[
            ("spidertron-linux-x86_64/evil", b'2', b""),
            ("spidertron-linux-x86_64/spidertron", b'0', b"x"),
            ("spidertron-linux-x86_64/spidertrond", b'0', b"x"),
            ("spidertron-linux-x86_64/spidertron-desktop", b'0', b"x"),
        ]);
        assert!(extract_release_binaries_for(&symlink_archive, ReleaseTarget::LINUX_X86_64).is_err());

        // Duplicate binary must be rejected!
        let dup_archive = build_synthetic_targz(&[
            ("spidertron-linux-x86_64/spidertron", b'0', b"a"),
            ("spidertron-linux-x86_64/spidertron", b'0', b"b"),
            ("spidertron-linux-x86_64/spidertrond", b'0', b"c"),
            ("spidertron-linux-x86_64/spidertron-desktop", b'0', b"d"),
        ]);
        assert!(extract_release_binaries_for(&dup_archive, ReleaseTarget::LINUX_X86_64).is_err());
    }

    #[test]
    fn windows_zip_hardening_stored_deflate_symlink_and_traversal() {
        for target in [ReleaseTarget::WINDOWS_X86_64, ReleaseTarget::WINDOWS_AARCH64] {
            let dir = target.payload_dir();
            let asset = target.asset_name();
            let b1 = format!("{dir}/spidertron.exe");
            let b2 = format!("{dir}/spidertrond.exe");
            let b3 = format!("{dir}/spidertron-desktop.exe");
            let reg_attr = 0o100755u32 << 16;

            // Mix Stored (0) and Deflate (8) entries
            let zip = build_synthetic_zip(&[
                (&b1, 0, reg_attr, b"MZ-cli-payload"),
                (&b2, 8, reg_attr, b"MZ-daemon-payload-repeated-repeated-repeated"),
                (&b3, 8, reg_attr, b"MZ-desktop-payload-repeated-repeated"),
            ]);
            let sha = format!("{}  {asset}\n", sha256_hex(&zip));
            verify_archive_checksum_for(&zip, sha.as_bytes(), &asset).unwrap();

            let extracted = extract_release_binaries_for(&zip, target).unwrap();
            assert_eq!(extracted.len(), 3);
            assert_eq!(extracted["spidertron.exe"], b"MZ-cli-payload");
            assert_eq!(
                extracted["spidertrond.exe"],
                b"MZ-daemon-payload-repeated-repeated-repeated"
            );

            // Symlink rejected
            let sym = build_synthetic_zip(&[
                (&format!("{dir}/evil.lnk"), 0, 0o120777u32 << 16, b"target"),
                (&b1, 0, reg_attr, b"a"),
                (&b2, 0, reg_attr, b"b"),
                (&b3, 0, reg_attr, b"c"),
            ]);
            assert!(extract_release_binaries_for(&sym, target).is_err());

            // Traversal rejected
            let trav = build_synthetic_zip(&[
                ("../escape.exe", 0, reg_attr, b"x"),
                (&b1, 0, reg_attr, b"a"),
                (&b2, 0, reg_attr, b"b"),
                (&b3, 0, reg_attr, b"c"),
            ]);
            assert!(extract_release_binaries_for(&trav, target).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn atomic_trio_install_and_fail_closed_on_version_mismatch() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let target = current_release_target().expect("unix test host must be a supported target");
        let payload_dir = target.payload_dir();
        let asset_name = target.asset_name();

        let dir = std::env::temp_dir().join(format!(
            "spidertron-updater-test-{}",
            crate::attribution::new_id()
        ));
        fs::create_dir_all(&dir).unwrap();

        // Seed existing v0.1.0 dummy executables
        let mut old_inos = BTreeMap::new();
        for bin in BINARY_NAMES {
            let p = dir.join(bin);
            fs::write(&p, format!("#!/bin/sh\necho '{bin} 0.1.0'\n")).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            old_inos.insert(bin, fs::metadata(&p).unwrap().ino());
        }

        let b1 = format!("{payload_dir}/spidertron");
        let b2 = format!("{payload_dir}/spidertrond");
        let b3 = format!("{payload_dir}/spidertron-desktop");
        let d_entry = format!("{payload_dir}/");

        // First: mismatched version in one candidate must fail closed leaving ALL 3 untouched.
        let bad_archive = build_synthetic_targz(&[
            (&b1, b'0', b"#!/bin/sh\necho 'spidertron 0.2.0'\n"),
            (&b2, b'0', b"#!/bin/sh\necho 'spidertrond 9.9.9'\n"),
            (&b3, b'0', b"#!/bin/sh\necho 'spidertron-desktop 0.2.0'\n"),
        ]);
        let bad_sha = format!("{}  {asset_name}\n", sha256_hex(&bad_archive));
        assert!(unix_install::install_archive_into_dir(
            &dir,
            &bad_archive,
            bad_sha.as_bytes(),
            "0.2.0",
            target,
        )
        .is_err());
        for bin in BINARY_NAMES {
            assert_eq!(fs::metadata(dir.join(bin)).unwrap().ino(), old_inos[bin]);
            assert_eq!(
                unix_install::read_installed_version(&dir.join(bin)).unwrap(),
                "0.1.0"
            );
        }

        // Second: valid matching v0.2.0 trio replaces all 3 atomically.
        let good_archive = build_synthetic_targz(&[
            (&d_entry, b'5', b""),
            (&b1, b'0', b"#!/bin/sh\necho 'spidertron 0.2.0'\n"),
            (&b2, b'0', b"#!/bin/sh\necho 'spidertrond 0.2.0'\n"),
            (&b3, b'0', b"#!/bin/sh\necho 'spidertron-desktop 0.2.0'\n"),
        ]);
        let good_sha = format!("{}  {asset_name}\n", sha256_hex(&good_archive));
        unix_install::install_archive_into_dir(
            &dir,
            &good_archive,
            good_sha.as_bytes(),
            "0.2.0",
            target,
        )
        .unwrap();

        for bin in BINARY_NAMES {
            assert_ne!(fs::metadata(dir.join(bin)).unwrap().ino(), old_inos[bin]);
            assert_eq!(
                unix_install::read_installed_version(&dir.join(bin)).unwrap(),
                "0.2.0"
            );
        }

        // Verify marker helper behavior
        assert!(!automatic_enabled(&dir.join("spidertrond"), false));
        fs::write(dir.join(MARKER_FILE), "enabled\n").unwrap();
        assert!(automatic_enabled(&dir.join("spidertrond"), false));
        assert!(!automatic_enabled(&dir.join("spidertrond"), true));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restart_helpers_filter_args_resolve_exe_and_wait_for_exit() {
        let filtered = filter_restart_args(&[
            "--api-addr".into(),
            "127.0.0.1:8443".into(),
            "--wait-pid".into(),
            "12345".into(),
            "--wait-pid=99999".into(),
            "--no-auto-update".into(),
        ]);
        assert_eq!(
            filtered,
            vec!["--api-addr", "127.0.0.1:8443", "--no-auto-update"]
        );

        let cur = std::env::current_exe().expect("current_exe");
        let resolved = resolve_restart_executable(Some(&cur)).expect("resolve_restart_executable");
        assert_eq!(resolved, cur);

        // Waiting on PID 0 or our own PID returns immediately without hanging.
        let started = Instant::now();
        wait_for_pid_exit(0, Duration::from_secs(2));
        wait_for_pid_exit(std::process::id(), Duration::from_secs(2));
        assert!(started.elapsed() < Duration::from_millis(500));

        // Waiting on a finished child process returns promptly once reaped.
        #[cfg(unix)]
        {
            let mut child = std::process::Command::new("/bin/sh")
                .args(["-c", "sleep 0.1"])
                .spawn()
                .expect("spawn short-lived helper");
            let pid = child.id();
            let reaper = std::thread::spawn(move || {
                let _ = child.wait();
            });
            wait_for_pid_exit(pid, Duration::from_secs(5));
            reaper.join().unwrap();
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    #[ignore = "Requires SPIDERTRON_TEST_RELEASE pointing to packaged platform release archive"]
    fn packaged_update_smoke() {
        let target = current_release_target().expect("current target must be supported");
        let archive_path = PathBuf::from(
            std::env::var("SPIDERTRON_TEST_RELEASE")
                .expect("Set SPIDERTRON_TEST_RELEASE to packaged release archive"),
        );
        let checksum_path = PathBuf::from(format!("{}.sha256", archive_path.display()));
        let archive = fs::read(&archive_path).expect("read packaged archive");
        let checksum = fs::read(&checksum_path).expect("read packaged checksum");
        assert!(archive.len() <= MAX_ARCHIVE_BYTES);

        let dir = std::env::temp_dir().join(format!(
            "spidertron-packaged-smoke-{}",
            crate::attribution::new_id()
        ));
        fs::create_dir_all(&dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let mut old_inos = BTreeMap::new();
            for bin in BINARY_NAMES {
                let p = dir.join(bin);
                fs::write(&p, format!("#!/bin/sh\necho '{bin} 0.0.1'\n")).unwrap();
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
                old_inos.insert(bin, fs::metadata(&p).unwrap().ino());
            }

            let _lock = unix_install::acquire_update_lock(&dir).unwrap();
            unix_install::install_archive_into_dir(
                &dir,
                &archive,
                &checksum,
                build_info::VERSION,
                target,
            )
            .expect("packaged release archive failed self-updater verification/install");

            for bin in BINARY_NAMES {
                let p = dir.join(bin);
                assert_ne!(fs::metadata(&p).unwrap().ino(), old_inos[bin]);
                assert_eq!(
                    unix_install::read_installed_version(&p).unwrap(),
                    build_info::VERSION
                );
            }
        }

        #[cfg(windows)]
        {
            let _lock = windows_install::acquire_update_lock(&dir).unwrap();
            windows_install::install_archive_into_dir(
                &dir,
                &archive,
                &checksum,
                build_info::VERSION,
                target,
            )
            .expect("packaged Windows release ZIP failed self-updater verification/install");

            for base in BINARY_NAMES {
                let p = dir.join(target.binary_filename(base));
                assert_eq!(
                    windows_install::read_installed_version(&p).unwrap(),
                    build_info::VERSION
                );
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
