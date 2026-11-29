//! Hardened user-level Linux self-updater for Spidertron.
//!
//! Trust & safety invariants:
//! - Queries only `pierce403/spidertron` latest stable release metadata over
//!   certificate-verifying HTTPS (`rustls` + `webpki-roots`), requiring HTTPS on
//!   every redirect hop (never using the proxy's insecure target TLS verifier).
//! - Accepts only strict numeric `vMAJOR.MINOR.PATCH` stable tags (no drafts,
//!   prereleases, equal versions, or downgrades) and constructs download URLs
//!   strictly from the validated tag (never trusting JSON-supplied URLs).
//! - Verifies exact 64-hex SHA-256 before decompressing or reading the archive.
//! - Parses strict POSIX ustar archives with bounded unpacked size and extracts
//!   only the exact three regular executable members (`spidertron`, `spidertrond`,
//!   `spidertron-desktop`), rejecting symlinks, links, devices, extensions, and
//!   path traversal.
//! - Stages sibling temporary files, validates `--version` on every candidate,
//!   rechecks device/inode under a Unix `flock` lockfile (opened with `O_NOFOLLOW`),
//!   and atomically renames executables without shell or `sudo`.

use crate::build_info;
use flate2::read::GzDecoder;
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
pub const ASSET_NAME: &str = "spidertron-linux-x86_64.tar.gz";
pub const PAYLOAD_DIR: &str = "spidertron-linux-x86_64";
pub const MARKER_FILE: &str = ".spidertron-auto-update";
pub const LOCK_FILE: &str = ".spidertron-update.lock";
pub const NO_AUTO_UPDATE_ENV: &str = "SPIDERTRON_NO_AUTO_UPDATE";
pub const BINARY_NAMES: [&str; 3] = ["spidertron", "spidertrond", "spidertron-desktop"];

pub const MAX_METADATA_BYTES: usize = 1024 * 1024;
pub const MAX_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_UNPACKED_BYTES: u64 = 128 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_REDIRECTS: usize = 8;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const TOTAL_DOWNLOAD_DEADLINE: Duration = Duration::from_secs(120);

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

pub fn verify_archive_checksum(archive: &[u8], checksum_bytes: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(checksum_bytes)
        .map_err(|_| "Invalid UTF-8 in release checksum file".to_string())?;
    let fields: Vec<&str> = text.split_whitespace().collect();
    if fields.len() != 2
        || fields[1] != ASSET_NAME
        || fields[0].len() != 64
        || !fields[0].bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err("Invalid release checksum file format".into());
    }
    if !sha256_hex(archive).eq_ignore_ascii_case(fields[0]) {
        return Err("Release SHA-256 mismatch; existing installation unchanged".into());
    }
    Ok(())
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
pub fn extract_release_binaries(archive: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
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

    let expected_members: BTreeMap<String, &str> = BINARY_NAMES
        .iter()
        .map(|bin| (format!("{PAYLOAD_DIR}/{bin}"), *bin))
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

        if let Some(&bin_name) = expected_members.get(name) {
            if !header[345..500].iter().all(|b| *b == 0) {
                return Err("Unexpected ustar prefix on executable member".into());
            }
            if typeflag == b'5' || size == 0 || extracted.contains_key(bin_name) {
                return Err(format!("Invalid, empty, or duplicate executable: {bin_name}"));
            }
            extracted.insert(bin_name.to_string(), data[start..end].to_vec());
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
    for bin in BINARY_NAMES {
        if !extracted.contains_key(bin) {
            return Err(format!("Release archive missing required executable: {bin}"));
        }
    }
    Ok(extracted)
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

        verify_archive_checksum(archive, checksum)?;
        let extracted = extract_release_binaries(archive)?;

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
            let target = install_dir.join(bin);
            fs::rename(&pending.0, &target)
                .map_err(|e| format!("Failed atomically replacing {}: {e}", target.display()))?;
        }

        Ok(())
    }
}

/// Check for a newer stable GitHub release without modifying binaries on disk.
pub fn check_for_updates(target_exe: &Path) -> Result<CheckOutcome, String> {
    #[cfg(not(unix))]
    {
        let _ = target_exe;
        return Err("Built-in self-updater currently supports Linux x86_64 only".into());
    }

    #[cfg(unix)]
    {
        let install_dir = target_exe
            .parent()
            .ok_or_else(|| "Cannot determine installation directory".to_string())?;
        let _lock = unix_install::acquire_update_lock(install_dir)?;
        let installed_version = unix_install::read_installed_version(target_exe)?;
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
}

/// Check GitHub for a newer stable release, verify SHA-256, selftest all 3 binaries, and install atomically.
pub fn apply_update_with_progress(
    target_exe: &Path,
    report: &mut dyn FnMut(UpdateEvent),
) -> Result<ApplyOutcome, String> {
    #[cfg(not(unix))]
    {
        let _ = (target_exe, report);
        return Err("Built-in self-updater currently supports Linux x86_64 only".into());
    }

    #[cfg(unix)]
    {
        let install_dir = target_exe
            .parent()
            .ok_or_else(|| "Cannot determine installation directory".to_string())?;
        let _lock = unix_install::acquire_update_lock(install_dir)?;
        let installed_version = unix_install::read_installed_version(target_exe)?;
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
        let asset_url = format!("{RELEASE_DOWNLOAD_BASE}/{tag}/{ASSET_NAME}");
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
        unix_install::install_archive_into_dir(
            install_dir,
            &archive_resp.body,
            &checksum_resp.body,
            &expected_version,
        )?;

        Ok(ApplyOutcome::Installed {
            previous_version: installed_version,
            installed_version: expected_version,
        })
    }
}

pub fn apply_update(target_exe: &Path) -> Result<ApplyOutcome, String> {
    apply_update_with_progress(target_exe, &mut |_| {})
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

    #[test]
    fn checksum_and_ustar_hardening() {
        let archive = build_synthetic_targz(&[
            ("spidertron-linux-x86_64/", b'5', b""),
            ("spidertron-linux-x86_64/spidertron", b'0', b"#!/bin/sh\necho spidertron 0.2.0\n"),
            ("spidertron-linux-x86_64/spidertrond", b'0', b"#!/bin/sh\necho spidertrond 0.2.0\n"),
            (
                "spidertron-linux-x86_64/spidertron-desktop",
                b'0',
                b"#!/bin/sh\necho spidertron-desktop 0.2.0\n",
            ),
        ]);
        let good_sha = format!("{}  {ASSET_NAME}\n", sha256_hex(&archive));
        verify_archive_checksum(&archive, good_sha.as_bytes()).unwrap();

        let bad_sha = format!("{}  {ASSET_NAME}\n", "0".repeat(64));
        assert!(verify_archive_checksum(&archive, bad_sha.as_bytes()).is_err());

        let wrong_name = format!("{}  other.tar.gz\n", sha256_hex(&archive));
        assert!(verify_archive_checksum(&archive, wrong_name.as_bytes()).is_err());

        let bins = extract_release_binaries(&archive).unwrap();
        assert_eq!(bins.len(), 3);

        // Symlink member must be rejected!
        let symlink_archive = build_synthetic_targz(&[
            ("spidertron-linux-x86_64/evil", b'2', b""),
            ("spidertron-linux-x86_64/spidertron", b'0', b"x"),
            ("spidertron-linux-x86_64/spidertrond", b'0', b"x"),
            ("spidertron-linux-x86_64/spidertron-desktop", b'0', b"x"),
        ]);
        assert!(extract_release_binaries(&symlink_archive).is_err());

        // Duplicate binary must be rejected!
        let dup_archive = build_synthetic_targz(&[
            ("spidertron-linux-x86_64/spidertron", b'0', b"a"),
            ("spidertron-linux-x86_64/spidertron", b'0', b"b"),
            ("spidertron-linux-x86_64/spidertrond", b'0', b"c"),
            ("spidertron-linux-x86_64/spidertron-desktop", b'0', b"d"),
        ]);
        assert!(extract_release_binaries(&dup_archive).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn atomic_trio_install_and_fail_closed_on_version_mismatch() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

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

        // First: mismatched version in one candidate must fail closed leaving ALL 3 untouched.
        let bad_archive = build_synthetic_targz(&[
            ("spidertron-linux-x86_64/spidertron", b'0', b"#!/bin/sh\necho 'spidertron 0.2.0'\n"),
            ("spidertron-linux-x86_64/spidertrond", b'0', b"#!/bin/sh\necho 'spidertrond 9.9.9'\n"),
            (
                "spidertron-linux-x86_64/spidertron-desktop",
                b'0',
                b"#!/bin/sh\necho 'spidertron-desktop 0.2.0'\n",
            ),
        ]);
        let bad_sha = format!("{}  {ASSET_NAME}\n", sha256_hex(&bad_archive));
        assert!(
            unix_install::install_archive_into_dir(&dir, &bad_archive, bad_sha.as_bytes(), "0.2.0")
                .is_err()
        );
        for bin in BINARY_NAMES {
            assert_eq!(fs::metadata(dir.join(bin)).unwrap().ino(), old_inos[bin]);
            assert_eq!(
                unix_install::read_installed_version(&dir.join(bin)).unwrap(),
                "0.1.0"
            );
        }

        // Second: valid matching v0.2.0 trio replaces all 3 atomically.
        let good_archive = build_synthetic_targz(&[
            ("spidertron-linux-x86_64/", b'5', b""),
            ("spidertron-linux-x86_64/spidertron", b'0', b"#!/bin/sh\necho 'spidertron 0.2.0'\n"),
            ("spidertron-linux-x86_64/spidertrond", b'0', b"#!/bin/sh\necho 'spidertrond 0.2.0'\n"),
            (
                "spidertron-linux-x86_64/spidertron-desktop",
                b'0',
                b"#!/bin/sh\necho 'spidertron-desktop 0.2.0'\n",
            ),
        ]);
        let good_sha = format!("{}  {ASSET_NAME}\n", sha256_hex(&good_archive));
        unix_install::install_archive_into_dir(&dir, &good_archive, good_sha.as_bytes(), "0.2.0")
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

    #[cfg(unix)]
    #[test]
    #[ignore = "Requires SPIDERTRON_TEST_RELEASE pointing to packaged spidertron-linux-x86_64.tar.gz"]
    fn packaged_update_smoke() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let archive_path = PathBuf::from(
            std::env::var("SPIDERTRON_TEST_RELEASE")
                .expect("Set SPIDERTRON_TEST_RELEASE to packaged spidertron-linux-x86_64.tar.gz"),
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
        let mut old_inos = BTreeMap::new();
        for bin in BINARY_NAMES {
            let p = dir.join(bin);
            fs::write(&p, format!("#!/bin/sh\necho '{bin} 0.0.1'\n")).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            old_inos.insert(bin, fs::metadata(&p).unwrap().ino());
        }

        let _lock = unix_install::acquire_update_lock(&dir).unwrap();
        unix_install::install_archive_into_dir(&dir, &archive, &checksum, build_info::VERSION)
            .expect("packaged release tarball failed self-updater verification/install");

        for bin in BINARY_NAMES {
            let p = dir.join(bin);
            assert_ne!(fs::metadata(&p).unwrap().ino(), old_inos[bin]);
            assert_eq!(
                unix_install::read_installed_version(&p).unwrap(),
                build_info::VERSION
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
