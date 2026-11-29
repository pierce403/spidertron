use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RoutingError {
    #[error("unsupported routing/auth mode: {0}")]
    UnsupportedMode(String),
    #[error("invalid routing configuration: {0}")]
    InvalidConfig(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum IpPreference {
    #[default]
    Auto,
    Ipv4Only,
    Ipv6Only,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamKind {
    #[default]
    Direct,
    HttpProxy,
    HttpsProxy,
    Socks5,
    /// Explicitly modeled so callers get a clear unsupported error instead of silent fallback.
    Socks4,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProxyAuthMode {
    #[default]
    None,
    Basic,
    /// Explicitly modeled so unsupported proxy auth schemes fail closed with a clear diagnostic.
    Digest,
    Ntlm,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteRule {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    /// Host glob pattern (e.g. `*`, `*.corp.local`, `127.0.0.1`).
    #[serde(default = "default_wildcard")]
    pub host_pattern: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub kind: UpstreamKind,
    #[serde(default)]
    pub proxy_host: Option<String>,
    #[serde(default)]
    pub proxy_port: Option<u16>,
    #[serde(default)]
    pub proxy_auth_mode: ProxyAuthMode,
    #[serde(default)]
    pub proxy_username: Option<String>,
    #[serde(default)]
    pub proxy_password: Option<String>,
    /// When `kind == HttpsProxy`, verify the upstream proxy's TLS certificate against trust anchors.
    #[serde(default)]
    pub proxy_verify_tls: bool,
    /// When `kind == Socks5`, send target hostname for remote proxy DNS resolution (`ATYP=0x03`).
    #[serde(default = "default_true")]
    pub remote_dns: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsOverride {
    pub host_pattern: String,
    pub connect_ip: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsPassThroughRule {
    pub host_pattern: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtlsClientProfile {
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// Strict host glob pattern; this client cert is NEVER sent to non-matching hosts.
    pub host_pattern: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub cert_pem: String,
    pub key_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TlsTrustPolicy {
    /// When false (default for local security testing), accepts self-signed target certificates.
    /// When true, strictly verifies target certificates against WebPKI roots + `custom_ca_pems`.
    #[serde(default)]
    pub verify_upstream_certs: bool,
    #[serde(default)]
    pub custom_ca_pems: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenerSpec {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub listen_addr: String,
    /// When true, accepts direct non-proxy-aware client connections (origin-form HTTP or raw TLS).
    #[serde(default)]
    pub invisible_mode: bool,
    #[serde(default)]
    pub redirect_host: Option<String>,
    #[serde(default)]
    pub redirect_port: Option<u16>,
    #[serde(default)]
    pub redirect_tls: Option<bool>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolOverride {
    #[default]
    Auto,
    Http1,
    Http2,
    H2c,
    /// Deliberately attempt HTTP/2 over TLS without advertising `h2` in ALPN.
    Http2NoAlpn,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpProtocolPolicy {
    /// Advertise `h2` alongside `http/1.1` on MITM client<->proxy TLS handshakes.
    #[serde(default = "default_true")]
    pub enable_h2_client: bool,
    /// Advertise `h2` alongside `http/1.1` on proxy<->origin TLS handshakes.
    #[serde(default = "default_true")]
    pub enable_h2_upstream: bool,
    /// When false, refuse silent downgrade from HTTP/2 to HTTP/1.1 if the peer only speaks HTTP/1.1.
    #[serde(default = "default_true")]
    pub allow_downgrade: bool,
}

impl Default for HttpProtocolPolicy {
    fn default() -> Self {
        Self {
            enable_h2_client: true,
            enable_h2_upstream: true,
            allow_downgrade: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default)]
    pub routes: Vec<RouteRule>,
    #[serde(default)]
    pub dns_overrides: Vec<DnsOverride>,
    #[serde(default)]
    pub tls_passthrough: Vec<TlsPassThroughRule>,
    #[serde(default)]
    pub mtls_profiles: Vec<MtlsClientProfile>,
    #[serde(default)]
    pub tls_trust: TlsTrustPolicy,
    #[serde(default)]
    pub http_protocol: HttpProtocolPolicy,
    #[serde(default)]
    pub ip_preference: IpPreference,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_io_timeout_ms")]
    pub io_timeout_ms: u64,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            routes: Vec::new(),
            dns_overrides: Vec::new(),
            tls_passthrough: Vec::new(),
            mtls_profiles: Vec::new(),
            tls_trust: TlsTrustPolicy::default(),
            http_protocol: HttpProtocolPolicy::default(),
            ip_preference: IpPreference::Auto,
            connect_timeout_ms: default_connect_timeout_ms(),
            io_timeout_ms: default_io_timeout_ms(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_wildcard() -> String {
    "*".to_string()
}

fn default_connect_timeout_ms() -> u64 {
    15_000
}

fn default_io_timeout_ms() -> u64 {
    30_000
}

/// Case-insensitive wildcard host matching supporting `*` and `?`.
pub fn host_glob_matches(pattern: &str, host: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    let val = host.trim().to_ascii_lowercase();
    if pat.is_empty() || pat == "*" {
        return true;
    }
    let p: Vec<char> = pat.chars().collect();
    let v: Vec<char> = val.chars().collect();
    let (mut pi, mut vi) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while vi < v.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == v[vi]) {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = vi;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            vi = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

impl RoutingConfig {
    /// Validate configuration and reject unsupported proxy schemes, unsupported auth modes,
    /// malformed IP overrides, or incomplete mTLS profiles explicitly.
    pub fn validate(&self) -> Result<(), RoutingError> {
        if self.connect_timeout_ms == 0 || self.io_timeout_ms == 0 {
            return Err(RoutingError::InvalidConfig(
                "connect_timeout_ms and io_timeout_ms must be > 0".to_string(),
            ));
        }
        for r in &self.routes {
            if !r.enabled {
                continue;
            }
            if r.kind == UpstreamKind::Socks4 {
                return Err(RoutingError::UnsupportedMode(
                    "SOCKS4 proxy routing is not supported; use socks5, http_proxy, or https_proxy"
                        .to_string(),
                ));
            }
            match r.proxy_auth_mode {
                ProxyAuthMode::Digest => {
                    return Err(RoutingError::UnsupportedMode(
                        "Digest upstream proxy authentication is not yet supported; use basic or none"
                            .to_string(),
                    ));
                }
                ProxyAuthMode::Ntlm => {
                    return Err(RoutingError::UnsupportedMode(
                        "NTLM upstream proxy authentication is not yet supported; use basic or none"
                            .to_string(),
                    ));
                }
                ProxyAuthMode::None | ProxyAuthMode::Basic => {}
            }
            if r.kind != UpstreamKind::Direct {
                let host_ok = r
                    .proxy_host
                    .as_deref()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                let port_ok = r.proxy_port.map(|p| p > 0).unwrap_or(false);
                if !host_ok || !port_ok {
                    return Err(RoutingError::InvalidConfig(format!(
                        "route '{}' ({:?}) requires non-empty proxy_host and proxy_port > 0",
                        r.name, r.kind
                    )));
                }
            }
        }
        for d in &self.dns_overrides {
            if !d.enabled {
                continue;
            }
            if d.connect_ip.trim().parse::<IpAddr>().is_err() {
                return Err(RoutingError::InvalidConfig(format!(
                    "DNS override for '{}' has invalid IP address '{}'",
                    d.host_pattern, d.connect_ip
                )));
            }
        }
        for m in &self.mtls_profiles {
            if !m.enabled {
                continue;
            }
            if m.host_pattern.trim().is_empty() || m.host_pattern.trim() == "*" {
                return Err(RoutingError::InvalidConfig(format!(
                    "mTLS profile '{}' must be scoped to a specific host or domain pattern (wildcard '*' is disallowed to prevent cross-target credential reuse)",
                    m.name
                )));
            }
            if !m.cert_pem.contains("BEGIN CERTIFICATE") || !m.key_pem.contains("BEGIN ") {
                return Err(RoutingError::InvalidConfig(format!(
                    "mTLS profile '{}' requires valid PEM certificate and private key",
                    m.name
                )));
            }
        }
        Ok(())
    }

    /// Select the highest-priority enabled route matching `(host, port)`.
    pub fn select_route(&self, host: &str, port: u16) -> Option<&RouteRule> {
        let mut best: Option<&RouteRule> = None;
        for r in &self.routes {
            if !r.enabled {
                continue;
            }
            if let Some(p) = r.port {
                if p != port {
                    continue;
                }
            }
            if !host_glob_matches(&r.host_pattern, host) {
                continue;
            }
            if best.map(|b| r.priority < b.priority).unwrap_or(true) {
                best = Some(r);
            }
        }
        best
    }

    /// Return the first enabled DNS override IP matching `host`.
    pub fn resolve_connect_ip(&self, host: &str) -> Option<&str> {
        self.dns_overrides
            .iter()
            .find(|d| d.enabled && host_glob_matches(&d.host_pattern, host))
            .map(|d| d.connect_ip.trim())
    }

    /// Check whether `(host, port)` is configured for opaque TLS pass-through (no MITM).
    pub fn should_passthrough_tls(&self, host: &str, port: u16) -> bool {
        self.tls_passthrough.iter().any(|r| {
            r.enabled
                && r.port.map(|p| p == port).unwrap_or(true)
                && host_glob_matches(&r.host_pattern, host)
        })
    }

    /// Select a host-scoped mTLS client certificate profile for `(host, port)`.
    /// Never matches wildcard `*` to protect against accidental cross-target credential reuse.
    pub fn select_mtls_profile(&self, host: &str, port: u16) -> Option<&MtlsClientProfile> {
        self.mtls_profiles.iter().find(|m| {
            m.enabled
                && m.host_pattern.trim() != "*"
                && m.port.map(|p| p == port).unwrap_or(true)
                && host_glob_matches(&m.host_pattern, host)
        })
    }

    /// Return a copy with proxy passwords and mTLS private keys redacted for safe display/export.
    pub fn redacted(&self) -> Self {
        let mut copy = self.clone();
        for r in &mut copy.routes {
            if r.proxy_password.as_deref().map(|s| !s.is_empty()).unwrap_or(false) {
                r.proxy_password = Some("<REDACTED>".to_string());
            }
        }
        for m in &mut copy.mtls_profiles {
            if !m.key_pem.is_empty() {
                m.key_pem = "<REDACTED>".to_string();
            }
        }
        copy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_dns_passthrough_and_mtls_selection_obey_scoping_rules() {
        let cfg = RoutingConfig {
            routes: vec![
                RouteRule {
                    id: "r1".into(),
                    name: "default".into(),
                    enabled: true,
                    priority: 100,
                    host_pattern: "*".into(),
                    port: None,
                    kind: UpstreamKind::HttpProxy,
                    proxy_host: Some("127.0.0.1".into()),
                    proxy_port: Some(8888),
                    proxy_auth_mode: ProxyAuthMode::Basic,
                    proxy_username: Some("u".into()),
                    proxy_password: Some("secret-pass".into()),
                    proxy_verify_tls: false,
                    remote_dns: true,
                },
                RouteRule {
                    id: "r2".into(),
                    name: "corp-socks".into(),
                    enabled: true,
                    priority: 10,
                    host_pattern: "*.corp.internal".into(),
                    port: None,
                    kind: UpstreamKind::Socks5,
                    proxy_host: Some("127.0.0.1".into()),
                    proxy_port: Some(1080),
                    proxy_auth_mode: ProxyAuthMode::None,
                    proxy_username: None,
                    proxy_password: None,
                    proxy_verify_tls: false,
                    remote_dns: true,
                },
            ],
            dns_overrides: vec![DnsOverride {
                host_pattern: "api.target.local".into(),
                connect_ip: "127.0.0.1".into(),
                enabled: true,
            }],
            tls_passthrough: vec![TlsPassThroughRule {
                host_pattern: "pinned.bank.local".into(),
                port: Some(443),
                enabled: true,
            }],
            mtls_profiles: vec![MtlsClientProfile {
                id: "m1".into(),
                name: "vault".into(),
                host_pattern: "vault.corp.internal".into(),
                port: None,
                enabled: true,
                cert_pem: "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----".into(),
                key_pem: "-----BEGIN PRIVATE KEY-----\nBBB\n-----END PRIVATE KEY-----".into(),
            }],
            ..Default::default()
        };

        cfg.validate().unwrap();
        assert_eq!(
            cfg.select_route("app.corp.internal", 443).unwrap().id,
            "r2"
        );
        assert_eq!(cfg.select_route("example.com", 443).unwrap().id, "r1");
        assert_eq!(cfg.resolve_connect_ip("api.target.local"), Some("127.0.0.1"));
        assert_eq!(cfg.resolve_connect_ip("other.local"), None);
        assert!(cfg.should_passthrough_tls("pinned.bank.local", 443));
        assert!(!cfg.should_passthrough_tls("pinned.bank.local", 8443));
        assert!(cfg.select_mtls_profile("vault.corp.internal", 443).is_some());
        assert!(cfg.select_mtls_profile("other.corp.internal", 443).is_none());

        let red = cfg.redacted();
        assert_eq!(red.routes[0].proxy_password.as_deref(), Some("<REDACTED>"));
        assert_eq!(red.mtls_profiles[0].key_pem, "<REDACTED>");
    }

    #[test]
    fn rejects_unsupported_modes_and_wildcard_mtls() {
        let bad_socks4 = RoutingConfig {
            routes: vec![RouteRule {
                id: "s4".into(),
                name: "s4".into(),
                enabled: true,
                priority: 1,
                host_pattern: "*".into(),
                port: None,
                kind: UpstreamKind::Socks4,
                proxy_host: Some("127.0.0.1".into()),
                proxy_port: Some(1080),
                proxy_auth_mode: ProxyAuthMode::None,
                proxy_username: None,
                proxy_password: None,
                proxy_verify_tls: false,
                remote_dns: true,
            }],
            ..Default::default()
        };
        assert!(matches!(
            bad_socks4.validate(),
            Err(RoutingError::UnsupportedMode(_))
        ));

        let bad_ntlm = RoutingConfig {
            routes: vec![RouteRule {
                id: "ntlm".into(),
                name: "ntlm".into(),
                enabled: true,
                priority: 1,
                host_pattern: "*".into(),
                port: None,
                kind: UpstreamKind::HttpProxy,
                proxy_host: Some("127.0.0.1".into()),
                proxy_port: Some(8080),
                proxy_auth_mode: ProxyAuthMode::Ntlm,
                proxy_username: Some("u".into()),
                proxy_password: Some("p".into()),
                proxy_verify_tls: false,
                remote_dns: true,
            }],
            ..Default::default()
        };
        assert!(matches!(
            bad_ntlm.validate(),
            Err(RoutingError::UnsupportedMode(_))
        ));

        let bad_mtls = RoutingConfig {
            mtls_profiles: vec![MtlsClientProfile {
                id: "w".into(),
                name: "wildcard".into(),
                host_pattern: "*".into(),
                port: None,
                enabled: true,
                cert_pem: "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----".into(),
                key_pem: "-----BEGIN PRIVATE KEY-----\nY\n-----END PRIVATE KEY-----".into(),
            }],
            ..Default::default()
        };
        assert!(matches!(
            bad_mtls.validate(),
            Err(RoutingError::InvalidConfig(_))
        ));
    }
}
