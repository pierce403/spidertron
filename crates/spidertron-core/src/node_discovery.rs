//! Local node discovery: each running node (the `spidertrond` daemon or the desktop's
//! embedded node) writes one small JSON record into a per-user directory so the CLI can find
//! it without knowing its ports. A record never contains a credential.
//!
//! A record is live only while its process exists and its Control API answers
//! `GET /api/health` with the record's random instance id; a client checks that before it
//! sends a token, so a port reused by another program does not receive one.

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Overrides the directory, for tests and for operators who keep several homes apart.
pub const NODES_DIR_ENV: &str = "SPIDERTRON_NODES_DIR";
/// The address the CLI used before discovery existed, and still uses when nothing is found.
pub const DEFAULT_API_URL: &str = "http://127.0.0.1:8443";
pub const RECORD_FORMAT: u32 = 1;
/// Records larger than this are not ours and are ignored.
const MAX_RECORD_BYTES: u64 = 16 * 1024;
/// Directory entries looked at, so a cluttered directory cannot slow the CLI down.
const MAX_DIR_ENTRIES: usize = 256;
const MAX_HEALTH_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Daemon,
    Desktop,
}

impl NodeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            NodeKind::Daemon => "daemon",
            NodeKind::Desktop => "desktop",
        }
    }
}

/// Where a node writes its record and what it calls itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryConfig {
    pub dir: PathBuf,
    pub kind: NodeKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeRecord {
    pub format: u32,
    /// Random per start; `/api/health` answers with the same value.
    pub instance_id: String,
    pub pid: u32,
    pub kind: NodeKind,
    pub version: String,
    pub started_at_ms: i64,
    /// `http://host:port` of the Control API, with a loopback host when bound to all addresses.
    pub api_url: String,
    /// Proxy listener addresses (`host:port`), primary first.
    #[serde(default)]
    pub proxy_addrs: Vec<String>,
}

impl NodeRecord {
    pub fn primary_proxy(&self) -> Option<&str> {
        self.proxy_addrs.first().map(String::as_str)
    }

    /// Whether this node listens on the CLI's historical default address.
    pub fn on_default_address(&self) -> bool {
        same_api_address(&self.api_url, DEFAULT_API_URL)
    }

    /// One line for people: `desktop v0.1.166 at http://127.0.0.1:38669 (proxy 127.0.0.1:42457)`.
    pub fn describe(&self) -> String {
        let proxy = self.primary_proxy().map(|p| format!(" (proxy {p})")).unwrap_or_default();
        format!("{} v{} at {}{proxy}", self.kind.as_str(), self.version, self.api_url)
    }
}

/// `$SPIDERTRON_NODES_DIR`, else a `nodes` directory beside the default database.
pub fn default_nodes_dir() -> PathBuf {
    match std::env::var(NODES_DIR_ENV) {
        Ok(dir) if !dir.trim().is_empty() => PathBuf::from(dir),
        _ => {
            let db = crate::build_info::default_db_path();
            db.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from(".")).join("nodes")
        }
    }
}

/// `http://host:port` for a bound socket; an unspecified address becomes loopback.
pub fn api_url_for(addr: std::net::SocketAddr) -> String {
    format!("http://{}", connectable_addr(addr))
}

/// A bound socket address a local client can connect to.
pub fn connectable_addr(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let ip = match addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    };
    std::net::SocketAddr::new(ip, addr.port())
}

/// Host and port of an `http://` URL (or a bare `host:port`).
pub fn api_host_port(url: &str) -> (String, u16) {
    let trimmed = url.trim();
    let rest = trimmed.strip_prefix("http://").unwrap_or(trimmed);
    let authority = rest.split('/').next().unwrap_or(rest);
    crate::http::split_host_port(authority, 8443)
}

/// Two Control API URLs name the same local socket (`localhost` counts as `127.0.0.1`).
pub fn same_api_address(a: &str, b: &str) -> bool {
    let norm = |url: &str| {
        let (host, port) = api_host_port(url);
        let host = host.to_ascii_lowercase();
        let host = if host == "localhost" { "127.0.0.1".to_string() } else { host };
        (host, port)
    };
    norm(a) == norm(b)
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        // A directory that already existed keeps its owner; tighten it when it is open to
        // others and we may. A shared directory we cannot change still works: the record
        // file itself is 0600 and carries no secret.
        if let Ok(meta) = std::fs::metadata(dir) {
            if meta.permissions().mode() & 0o077 != 0 {
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

fn record_file_name(instance_id: &str) -> Option<String> {
    // The id becomes a file name, so only plain characters are accepted.
    (!instance_id.is_empty()
        && instance_id.len() <= 64
        && instance_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
    .then(|| format!("{instance_id}.json"))
}

/// Writes `record` atomically (temporary file, then rename) and returns its path.
pub fn write_record(dir: &Path, record: &NodeRecord) -> std::io::Result<PathBuf> {
    let name = record_file_name(&record.instance_id)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid instance id"))?;
    create_private_dir(dir)?;
    let path = dir.join(&name);
    let tmp = dir.join(format!(".{name}.tmp"));
    let body = serde_json::to_vec_pretty(record).map_err(std::io::Error::other)?;
    let _ = std::fs::remove_file(&tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    {
        let mut file = options.open(&tmp)?;
        file.write_all(&body)?;
        file.sync_all()?;
    }
    if let Err(err) = std::fs::rename(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(path)
}

/// Removes a record written by [`write_record`]; a missing file is not an error.
pub fn remove_record(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// Every well-formed record in `dir`, with its path, oldest start first. Unreadable,
/// oversized and foreign files are skipped.
pub fn read_records(dir: &Path) -> Vec<(PathBuf, NodeRecord)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten().take(MAX_DIR_ENTRIES) {
        let path = entry.path();
        let is_record = path.file_name().and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".json") && !n.starts_with('.'));
        if !is_record {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() || meta.len() > MAX_RECORD_BYTES {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let Ok(record) = serde_json::from_slice::<NodeRecord>(&bytes) else { continue };
        if record.format != RECORD_FORMAT || record_file_name(&record.instance_id).is_none() {
            continue;
        }
        out.push((path, record));
    }
    out.sort_by(|a, b| a.1.started_at_ms.cmp(&b.1.started_at_ms).then_with(|| a.1.instance_id.cmp(&b.1.instance_id)));
    out
}

/// Whether a process with this id exists. Unknown platforms answer `true` and leave the
/// decision to the health check.
pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(unix)]
    {
        // SAFETY: kill(pid, 0) checks existence without delivering a signal.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        // EPERM: it exists but belongs to someone else.
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const WAIT_TIMEOUT: u32 = 0x0000_0102;
        const ERROR_ACCESS_DENIED: i32 = 5;
        extern "system" {
            fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut std::ffi::c_void;
            fn WaitForSingleObject(handle: *mut std::ffi::c_void, milliseconds: u32) -> u32;
            fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
        }
        // SAFETY: standard Win32 calls; the handle is checked for null and closed.
        unsafe {
            let handle = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return std::io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED);
            }
            let running = WaitForSingleObject(handle, 0) == WAIT_TIMEOUT;
            let _ = CloseHandle(handle);
            running
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        true
    }
}

/// The instance id the Control API at `api_url` reports on `/api/health`, if it answers.
/// Plain HTTP over a loopback socket; sends no credential.
pub fn probe_instance_id(api_url: &str, timeout: Duration) -> Option<String> {
    use std::net::ToSocketAddrs;
    let (host, port) = api_host_port(api_url);
    let addr = (host.as_str(), port).to_socket_addrs().ok()?.next()?;
    let mut stream = std::net::TcpStream::connect_timeout(&addr, timeout).ok()?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    let host_header = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let request = format!("GET /api/health HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    while raw.len() < MAX_HEALTH_BYTES {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&raw);
    if !text.starts_with("HTTP/1.1 200") && !text.starts_with("HTTP/1.0 200") {
        return None;
    }
    let body = &text[text.find("\r\n\r\n")? + 4..];
    let json_start = body.find('{')?;
    let json_end = body.rfind('}')?;
    let value: serde_json::Value = serde_json::from_str(body.get(json_start..=json_end)?).ok()?;
    value.get("instance_id")?.as_str().map(str::to_string)
}

/// What a scan of the directory found.
#[derive(Debug, Default)]
pub struct Discovery {
    /// Records whose process runs and whose API confirmed the instance id.
    pub live: Vec<NodeRecord>,
    /// Records whose process runs but whose API did not confirm (starting, hung, or the
    /// port belongs to something else now). Kept on disk.
    pub unconfirmed: Vec<NodeRecord>,
    /// Records of processes that no longer exist; removed from disk.
    pub removed_stale: usize,
}

/// Reads `dir`, deletes records of exited processes and confirms the rest over HTTP.
pub fn discover(dir: &Path, timeout: Duration) -> Discovery {
    let mut found = Discovery::default();
    for (path, record) in read_records(dir) {
        if !pid_alive(record.pid) {
            remove_record(&path);
            found.removed_stale += 1;
            continue;
        }
        if probe_instance_id(&record.api_url, timeout).as_deref() == Some(record.instance_id.as_str()) {
            found.live.push(record);
        } else {
            found.unconfirmed.push(record);
        }
    }
    found
}

/// How a client without an explicit API URL picks a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeChoice {
    /// No live node: fall back to [`DEFAULT_API_URL`].
    Default,
    /// The only live node.
    Only(NodeRecord),
    /// Several live nodes; this one is on the default address. `others` are the rest.
    DefaultAmongSeveral { chosen: NodeRecord, others: Vec<NodeRecord> },
    /// Several live nodes and none on the default address: the caller has to choose.
    Ambiguous(Vec<NodeRecord>),
}

impl NodeChoice {
    pub fn api_url(&self) -> Option<String> {
        match self {
            NodeChoice::Default => Some(DEFAULT_API_URL.to_string()),
            NodeChoice::Only(record) | NodeChoice::DefaultAmongSeveral { chosen: record, .. } => Some(record.api_url.clone()),
            NodeChoice::Ambiguous(_) => None,
        }
    }

    pub fn record(&self) -> Option<&NodeRecord> {
        match self {
            NodeChoice::Only(record) | NodeChoice::DefaultAmongSeveral { chosen: record, .. } => Some(record),
            _ => None,
        }
    }
}

pub fn choose_node(live: &[NodeRecord]) -> NodeChoice {
    match live {
        [] => NodeChoice::Default,
        [one] => NodeChoice::Only(one.clone()),
        many => match many.iter().position(NodeRecord::on_default_address) {
            Some(index) => {
                let mut others = many.to_vec();
                let chosen = others.remove(index);
                NodeChoice::DefaultAmongSeveral { chosen, others }
            }
            None => NodeChoice::Ambiguous(many.to_vec()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str, api: &str, pid: u32) -> NodeRecord {
        NodeRecord {
            format: RECORD_FORMAT, instance_id: id.into(), pid, kind: NodeKind::Desktop,
            version: "0.0.1".into(), started_at_ms: 1, api_url: api.into(), proxy_addrs: vec!["127.0.0.1:9".into()],
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("spidertron-nodes-{name}-{}", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn records_round_trip_privately_and_foreign_files_are_ignored() {
        let dir = scratch("roundtrip").join("nested");
        let mine = record("0f6c7a52-1111-4a3b-9c1d-000000000001", "http://127.0.0.1:38669", std::process::id());
        let path = write_record(&dir, &mine).unwrap();
        assert_eq!(path.file_name().unwrap().to_str().unwrap(), "0f6c7a52-1111-4a3b-9c1d-000000000001.json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::write(dir.join("junk.json"), b"{not json").unwrap();
        std::fs::write(dir.join("other.txt"), b"{}").unwrap();
        std::fs::write(dir.join("big.json"), vec![b' '; (MAX_RECORD_BYTES + 1) as usize]).unwrap();
        let mut future = mine.clone();
        future.format = 99;
        future.instance_id = "future".into();
        std::fs::write(dir.join("future.json"), serde_json::to_vec(&future).unwrap()).unwrap();
        let read = read_records(&dir);
        assert_eq!(read.len(), 1, "{read:?}");
        assert_eq!(read[0].1, mine);
        // Overwriting is atomic and leaves no temporary file behind.
        write_record(&dir, &mine).unwrap();
        assert!(!std::fs::read_dir(&dir).unwrap().flatten().any(|e| e.file_name().to_string_lossy().ends_with(".tmp")));
        remove_record(&path);
        remove_record(&path);
        assert!(read_records(&dir).is_empty());
        assert!(write_record(&dir, &record("../escape", "http://127.0.0.1:1", 1)).is_err());
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn exited_processes_are_removed_and_unanswered_ports_are_not_live() {
        let dir = scratch("stale");
        // A pid far above any real one: the process does not exist.
        let gone = record("gone", "http://127.0.0.1:1", 0x3fff_fff0);
        let gone_path = write_record(&dir, &gone).unwrap();
        // This process exists, but nothing answers health with that id on this port.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let silent = record("silent", &api_url_for(listener.local_addr().unwrap()), std::process::id());
        drop(listener);
        write_record(&dir, &silent).unwrap();
        let found = discover(&dir, Duration::from_millis(300));
        assert_eq!((found.live.len(), found.unconfirmed.len(), found.removed_stale), (0, 1, 1));
        assert!(!gone_path.exists());
        assert!(!pid_alive(0) && pid_alive(std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn health_probe_reads_the_instance_id() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = api_url_for(listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for body in [r#"{"ok":true,"instance_id":"abc-123"}"#, r#"{"ok":true}"#] {
                let (mut socket, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let n = socket.read(&mut buf).unwrap();
                assert!(String::from_utf8_lossy(&buf[..n]).starts_with("GET /api/health HTTP/1.1\r\n"));
                assert!(!String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase().contains("authorization"));
                let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                socket.write_all(reply.as_bytes()).unwrap();
            }
        });
        assert_eq!(probe_instance_id(&url, Duration::from_secs(2)).as_deref(), Some("abc-123"));
        assert_eq!(probe_instance_id(&url, Duration::from_secs(2)), None);
        server.join().unwrap();
    }

    #[test]
    fn choice_follows_the_one_node_and_default_address_rules() {
        let desktop = record("d", "http://127.0.0.1:38669", 1);
        let daemon = record("a", "http://localhost:8443", 2);
        let other = record("o", "http://127.0.0.1:40000", 3);
        assert_eq!(choose_node(&[]), NodeChoice::Default);
        assert_eq!(choose_node(&[]).api_url().as_deref(), Some(DEFAULT_API_URL));
        assert_eq!(choose_node(std::slice::from_ref(&desktop)), NodeChoice::Only(desktop.clone()));
        assert_eq!(
            choose_node(&[desktop.clone(), daemon.clone(), other.clone()]),
            NodeChoice::DefaultAmongSeveral { chosen: daemon.clone(), others: vec![desktop.clone(), other.clone()] }
        );
        let ambiguous = choose_node(&[desktop.clone(), other.clone()]);
        assert_eq!(ambiguous, NodeChoice::Ambiguous(vec![desktop.clone(), other]));
        assert_eq!(ambiguous.api_url(), None);
        assert!(daemon.on_default_address() && !desktop.on_default_address());
        assert!(same_api_address("http://127.0.0.1:8443/", "127.0.0.1:8443") && !same_api_address(DEFAULT_API_URL, "http://127.0.0.1:8444"));
        assert_eq!(api_url_for("0.0.0.0:9000".parse().unwrap()), "http://127.0.0.1:9000");
        assert_eq!(api_url_for("[::]:9000".parse().unwrap()), "http://[::1]:9000");
        assert_eq!(desktop.describe(), "desktop v0.0.1 at http://127.0.0.1:38669 (proxy 127.0.0.1:9)");
    }

    #[test]
    fn nodes_dir_sits_beside_the_default_database() {
        let dir = default_nodes_dir();
        if std::env::var(NODES_DIR_ENV).map(|v| v.trim().is_empty()).unwrap_or(true) {
            assert_eq!(dir, crate::build_info::default_db_path().parent().unwrap().join("nodes"));
        }
    }
}
