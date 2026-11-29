use crate::ca::{build_upstream_tls_config_for_target, ensure_crypto_provider};
use crate::wire::read_raw_http_response;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use spidertron_core::http::{parse_raw_response, split_host_port};
use spidertron_core::routing::{
    IpPreference, ProxyAuthMode, RouteRule, RoutingConfig, TlsTrustPolicy, UpstreamKind,
};
use spidertron_store::ProjectStore;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio_rustls::TlsConnector;

const META_ROUTING_PREFIX: &str = "routing_config:";

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxedStream = Box<dyn AsyncStream>;

#[derive(Debug, Clone)]
pub struct TargetEndpoint {
    /// Logical destination host (used for route matching, mTLS scoping, and default SNI).
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    /// Optional explicit connect IP overriding DNS / project DNS overrides.
    pub connect_ip_override: Option<String>,
    /// Optional explicit TLS SNI overriding `host`.
    pub sni_override: Option<String>,
    /// ALPN protocols advertised on the upstream TLS handshake (defaults to `["http/1.1"]`).
    pub alpn_protocols: Vec<Vec<u8>>,
}

impl TargetEndpoint {
    pub fn new(host: impl Into<String>, port: u16, use_tls: bool) -> Self {
        Self {
            host: host.into(),
            port,
            use_tls,
            connect_ip_override: None,
            sni_override: None,
            alpn_protocols: vec![b"http/1.1".to_vec()],
        }
    }
}

pub struct TcpConnected {
    pub stream: BoxedStream,
    pub route_label: String,
    pub connected_addr: String,
    pub transforms: Vec<String>,
}

pub struct ConnectedTarget {
    pub stream: BoxedStream,
    pub route_label: String,
    pub connected_addr: String,
    pub sni_used: Option<String>,
    pub mtls_profile: Option<String>,
    pub negotiated_alpn: Option<String>,
    pub peer_cert_sha256: Option<String>,
    pub transforms: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TransportError {
    pub stage: &'static str,
    pub message: String,
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.stage, self.message)
    }
}

impl std::error::Error for TransportError {}

pub fn load_project_routing_config(store: &dyn ProjectStore, project_id: &str) -> RoutingConfig {
    let key = format!("{META_ROUTING_PREFIX}{project_id}");
    store
        .get_meta(&key)
        .ok()
        .flatten()
        .and_then(|json| serde_json::from_str::<RoutingConfig>(&json).ok())
        .unwrap_or_default()
}

pub fn save_project_routing_config(
    store: &dyn ProjectStore,
    project_id: &str,
    cfg: &RoutingConfig,
) -> Result<(), String> {
    cfg.validate().map_err(|e| e.to_string())?;
    let key = format!("{META_ROUTING_PREFIX}{project_id}");
    let json = serde_json::to_string(cfg).map_err(|e| e.to_string())?;
    store.set_meta(&key, &json).map_err(|e| e.to_string())
}

/// Parse a legacy CLI `--upstream-proxy` string (`http://[u:p@]host:port`, `https://...`,
/// `socks5://...`, or bare `host:port`) into a `RouteRule`, rejecting unknown schemes cleanly.
pub fn parse_upstream_proxy_uri(uri: &str) -> Result<RouteRule, TransportError> {
    let trimmed = uri.trim();
    let (kind, rest, default_port) = if let Some(r) = trimmed.strip_prefix("http://") {
        (UpstreamKind::HttpProxy, r, 8080)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (UpstreamKind::HttpsProxy, r, 8443)
    } else if let Some(r) = trimmed.strip_prefix("socks5://") {
        (UpstreamKind::Socks5, r, 1080)
    } else if let Some(r) = trimmed.strip_prefix("socks5h://") {
        (UpstreamKind::Socks5, r, 1080)
    } else if trimmed.contains("://") {
        return Err(TransportError {
            stage: "routing",
            message: format!("unsupported upstream proxy scheme in '{trimmed}'"),
        });
    } else {
        (UpstreamKind::HttpProxy, trimmed, 8080)
    };

    let authority = rest.split('/').next().unwrap_or(rest);
    let (creds, host_port) = match authority.rsplit_once('@') {
        Some((c, hp)) => (Some(c), hp),
        None => (None, authority),
    };
    let (proxy_host, proxy_port) = split_host_port(host_port, default_port);
    if proxy_host.is_empty() {
        return Err(TransportError {
            stage: "routing",
            message: format!("empty upstream proxy host in '{trimmed}'"),
        });
    }
    let (auth_mode, user, pass) = match creds {
        Some(c) => {
            let (u, p) = c.split_once(':').unwrap_or((c, ""));
            (
                ProxyAuthMode::Basic,
                Some(u.to_string()),
                Some(p.to_string()),
            )
        }
        None => (ProxyAuthMode::None, None, None),
    };

    Ok(RouteRule {
        id: "cli-default".to_string(),
        name: "node-upstream-proxy".to_string(),
        enabled: true,
        priority: 1000,
        host_pattern: "*".to_string(),
        port: None,
        kind,
        proxy_host: Some(proxy_host),
        proxy_port: Some(proxy_port),
        proxy_auth_mode: auth_mode,
        proxy_username: user,
        proxy_password: pass,
        proxy_verify_tls: false,
        remote_dns: true,
    })
}

async fn resolve_socket_addrs(
    host: &str,
    port: u16,
    ip_pref: IpPreference,
) -> Result<Vec<SocketAddr>, TransportError> {
    let resolved: Vec<SocketAddr> = if let Ok(ip) = host.trim().parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        lookup_host((host, port))
            .await
            .map_err(|e| TransportError {
                stage: "dns",
                message: format!("DNS lookup failed for {host}:{port}: {e}"),
            })?
            .collect()
    };

    let filtered: Vec<SocketAddr> = match ip_pref {
        IpPreference::Auto => resolved,
        IpPreference::Ipv4Only => resolved.into_iter().filter(|a| a.is_ipv4()).collect(),
        IpPreference::Ipv6Only => resolved.into_iter().filter(|a| a.is_ipv6()).collect(),
    };

    if filtered.is_empty() {
        return Err(TransportError {
            stage: "dns",
            message: format!(
                "no addresses resolved for {host}:{port} matching ip_preference={ip_pref:?}"
            ),
        });
    }
    Ok(filtered)
}

async fn dial_tcp_with_pref(
    host: &str,
    port: u16,
    ip_pref: IpPreference,
) -> Result<(TcpStream, SocketAddr), TransportError> {
    let addrs = resolve_socket_addrs(host, port, ip_pref).await?;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok((s, addr));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(TransportError {
        stage: "upstream_connect",
        message: format!(
            "TCP connect to {host}:{port} failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no reachable address".into())
        ),
    })
}

async fn http_connect_tunnel(
    mut stream: BoxedStream,
    dest_host: &str,
    dest_port: u16,
    route: &RouteRule,
) -> Result<BoxedStream, TransportError> {
    let authority = if dest_host.contains(':') && !dest_host.starts_with('[') {
        format!("[{dest_host}]:{dest_port}")
    } else {
        format!("{dest_host}:{dest_port}")
    };

    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    match route.proxy_auth_mode {
        ProxyAuthMode::None => {}
        ProxyAuthMode::Basic => {
            let user = route.proxy_username.as_deref().unwrap_or("");
            let pass = route.proxy_password.as_deref().unwrap_or("");
            let encoded = STANDARD.encode(format!("{user}:{pass}"));
            req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
        }
        ProxyAuthMode::Digest | ProxyAuthMode::Ntlm => {
            return Err(TransportError {
                stage: "routing",
                message: format!(
                    "unsupported upstream proxy authentication mode: {:?}",
                    route.proxy_auth_mode
                ),
            });
        }
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| TransportError {
            stage: "upstream_proxy",
            message: format!("failed writing CONNECT to upstream proxy: {e}"),
        })?;
    stream.flush().await.map_err(|e| TransportError {
        stage: "upstream_proxy",
        message: format!("failed flushing CONNECT to upstream proxy: {e}"),
    })?;

    let mut leftover = Vec::new();
    let resp_raw = read_raw_http_response(&mut stream, &mut leftover, "CONNECT")
        .await
        .map_err(|e| TransportError {
            stage: "upstream_proxy",
            message: format!("failed reading CONNECT response from upstream proxy: {e}"),
        })?;
    let parsed = parse_raw_response(&resp_raw).map_err(|e| TransportError {
        stage: "upstream_proxy",
        message: format!("malformed CONNECT response from upstream proxy: {e}"),
    })?;
    if !(200..300).contains(&parsed.status_code) {
        return Err(TransportError {
            stage: "upstream_proxy",
            message: format!(
                "upstream proxy rejected CONNECT {authority} with HTTP {} {}",
                parsed.status_code, parsed.reason
            ),
        });
    }
    Ok(stream)
}

async fn socks5_handshake(
    mut stream: TcpStream,
    dest_host: &str,
    dest_port: u16,
    route: &RouteRule,
    ip_pref: IpPreference,
) -> Result<BoxedStream, TransportError> {
    let use_userpass = match route.proxy_auth_mode {
        ProxyAuthMode::None => false,
        ProxyAuthMode::Basic => true,
        other => {
            return Err(TransportError {
                stage: "routing",
                message: format!("SOCKS5 does not support auth mode {other:?}"),
            });
        }
    };

    // 1. Greeting: VER=5, NMETHODS=1, METHOD=(0x00 or 0x02)
    let method_byte: u8 = if use_userpass { 0x02 } else { 0x00 };
    stream
        .write_all(&[0x05, 0x01, method_byte])
        .await
        .map_err(|e| TransportError {
            stage: "upstream_proxy",
            message: format!("SOCKS5 greeting write failed: {e}"),
        })?;
    let mut choice = [0u8; 2];
    stream
        .read_exact(&mut choice)
        .await
        .map_err(|e| TransportError {
            stage: "upstream_proxy",
            message: format!("SOCKS5 method selection read failed: {e}"),
        })?;
    if choice[0] != 0x05 || choice[1] != method_byte {
        return Err(TransportError {
            stage: "upstream_proxy",
            message: format!(
                "SOCKS5 proxy rejected auth method (ver={}, selected=0x{:02x})",
                choice[0], choice[1]
            ),
        });
    }

    // 2. Optional RFC 1929 Username/Password subnegotiation
    if use_userpass {
        let user = route.proxy_username.as_deref().unwrap_or("").as_bytes();
        let pass = route.proxy_password.as_deref().unwrap_or("").as_bytes();
        if user.len() > 255 || pass.len() > 255 {
            return Err(TransportError {
                stage: "routing",
                message: "SOCKS5 username/password exceeds 255 bytes".to_string(),
            });
        }
        let mut auth_msg = Vec::with_capacity(3 + user.len() + pass.len());
        auth_msg.push(0x01);
        auth_msg.push(user.len() as u8);
        auth_msg.extend_from_slice(user);
        auth_msg.push(pass.len() as u8);
        auth_msg.extend_from_slice(pass);
        stream
            .write_all(&auth_msg)
            .await
            .map_err(|e| TransportError {
                stage: "upstream_proxy",
                message: format!("SOCKS5 auth write failed: {e}"),
            })?;
        let mut auth_resp = [0u8; 2];
        stream
            .read_exact(&mut auth_resp)
            .await
            .map_err(|e| TransportError {
                stage: "upstream_proxy",
                message: format!("SOCKS5 auth reply read failed: {e}"),
            })?;
        if auth_resp[1] != 0x00 {
            return Err(TransportError {
                stage: "upstream_proxy",
                message: format!(
                    "SOCKS5 authentication failed (status=0x{:02x})",
                    auth_resp[1]
                ),
            });
        }
    }

    // 3. CONNECT request
    let mut req = vec![0x05u8, 0x01, 0x00];
    if let Ok(ip) = dest_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else if route.remote_dns {
        let host_b = dest_host.as_bytes();
        if host_b.len() > 255 {
            return Err(TransportError {
                stage: "routing",
                message: "SOCKS5 destination hostname exceeds 255 bytes".to_string(),
            });
        }
        req.push(0x03);
        req.push(host_b.len() as u8);
        req.extend_from_slice(host_b);
    } else {
        let resolved = resolve_socket_addrs(dest_host, dest_port, ip_pref).await?;
        match resolved[0].ip() {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    }
    req.extend_from_slice(&dest_port.to_be_bytes());
    stream.write_all(&req).await.map_err(|e| TransportError {
        stage: "upstream_proxy",
        message: format!("SOCKS5 CONNECT write failed: {e}"),
    })?;
    stream.flush().await.map_err(|e| TransportError {
        stage: "upstream_proxy",
        message: format!("SOCKS5 CONNECT flush failed: {e}"),
    })?;

    // 4. Read SOCKS5 reply header [VER, REP, RSV, ATYP]
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| TransportError {
            stage: "upstream_proxy",
            message: format!("SOCKS5 CONNECT reply read failed: {e}"),
        })?;
    if head[0] != 0x05 {
        return Err(TransportError {
            stage: "upstream_proxy",
            message: format!("SOCKS5 invalid reply version {}", head[0]),
        });
    }
    if head[1] != 0x00 {
        return Err(TransportError {
            stage: "upstream_proxy",
            message: format!("SOCKS5 CONNECT rejected with reply code 0x{:02x}", head[1]),
        });
    }
    // Consume BND.ADDR + BND.PORT
    match head[3] {
        0x01 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await.map_err(|e| TransportError {
                stage: "upstream_proxy",
                message: format!("SOCKS5 IPv4 bind read failed: {e}"),
            })?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(|e| TransportError {
                stage: "upstream_proxy",
                message: format!("SOCKS5 domain bind len read failed: {e}"),
            })?;
            let mut buf = vec![0u8; len[0] as usize + 2];
            stream
                .read_exact(&mut buf)
                .await
                .map_err(|e| TransportError {
                    stage: "upstream_proxy",
                    message: format!("SOCKS5 domain bind read failed: {e}"),
                })?;
        }
        0x04 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await.map_err(|e| TransportError {
                stage: "upstream_proxy",
                message: format!("SOCKS5 IPv6 bind read failed: {e}"),
            })?;
        }
        atyp => {
            return Err(TransportError {
                stage: "upstream_proxy",
                message: format!("SOCKS5 unsupported bind ATYP 0x{atyp:02x}"),
            });
        }
    }

    Ok(Box::new(stream))
}

/// Establish a raw TCP (or tunneled proxy) connection to `endpoint` honoring the shared
/// `RoutingConfig` (direct, HTTP CONNECT, TLS-to-HTTPS-proxy, SOCKS5, DNS overrides, IPv4/IPv6,
/// and connect timeout). Used by both `connect_target` and opaque TLS pass-through.
pub async fn connect_target_tcp(
    endpoint: &TargetEndpoint,
    routing: &RoutingConfig,
    fallback_upstream: Option<&str>,
) -> Result<TcpConnected, TransportError> {
    routing.validate().map_err(|e| TransportError {
        stage: "routing",
        message: e.to_string(),
    })?;

    let timeout_dur = Duration::from_millis(routing.connect_timeout_ms.max(100));
    tokio::time::timeout(
        timeout_dur,
        connect_target_tcp_inner(endpoint, routing, fallback_upstream),
    )
    .await
    .map_err(|_| TransportError {
        stage: "timeout",
        message: format!(
            "connect to {}:{} timed out after {}ms",
            endpoint.host, endpoint.port, routing.connect_timeout_ms
        ),
    })?
}

async fn connect_target_tcp_inner(
    endpoint: &TargetEndpoint,
    routing: &RoutingConfig,
    fallback_upstream: Option<&str>,
) -> Result<TcpConnected, TransportError> {
    let mut transforms = Vec::new();

    let effective_connect_host: String = if let Some(ref ip) = endpoint.connect_ip_override {
        let trimmed = ip.trim();
        if !trimmed.is_empty() {
            transforms.push(format!("connect_ip:{trimmed}"));
            trimmed.to_string()
        } else {
            endpoint.host.clone()
        }
    } else if let Some(ip) = routing.resolve_connect_ip(&endpoint.host) {
        transforms.push(format!("dns_override:{ip}"));
        ip.to_string()
    } else {
        endpoint.host.clone()
    };

    let selected_route: Option<RouteRule> =
        if let Some(r) = routing.select_route(&endpoint.host, endpoint.port) {
            Some(r.clone())
        } else if let Some(uri) = fallback_upstream.filter(|s| !s.trim().is_empty()) {
            Some(parse_upstream_proxy_uri(uri)?)
        } else {
            None
        };

    match selected_route {
        None
        | Some(RouteRule {
            kind: UpstreamKind::Direct,
            ..
        }) => {
            let (tcp, addr) =
                dial_tcp_with_pref(&effective_connect_host, endpoint.port, routing.ip_preference)
                    .await?;
            Ok(TcpConnected {
                stream: Box::new(tcp),
                route_label: "direct".to_string(),
                connected_addr: addr.to_string(),
                transforms,
            })
        }
        Some(route) => {
            let p_host = route.proxy_host.as_deref().unwrap_or("");
            let p_port = route.proxy_port.unwrap_or(0);
            match route.kind {
                UpstreamKind::HttpProxy => {
                    let (tcp, addr) =
                        dial_tcp_with_pref(p_host, p_port, routing.ip_preference).await?;
                    let tunneled = http_connect_tunnel(
                        Box::new(tcp),
                        &effective_connect_host,
                        endpoint.port,
                        &route,
                    )
                    .await?;
                    transforms.push(format!("route:http_proxy:{p_host}:{p_port}"));
                    Ok(TcpConnected {
                        stream: tunneled,
                        route_label: "http_proxy".to_string(),
                        connected_addr: addr.to_string(),
                        transforms,
                    })
                }
                UpstreamKind::HttpsProxy => {
                    ensure_crypto_provider();
                    let (tcp, addr) =
                        dial_tcp_with_pref(p_host, p_port, routing.ip_preference).await?;
                    let proxy_trust = TlsTrustPolicy {
                        verify_upstream_certs: route.proxy_verify_tls,
                        custom_ca_pems: routing.tls_trust.custom_ca_pems.clone(),
                    };
                    let proxy_tls_cfg =
                        build_upstream_tls_config_for_target(&proxy_trust, None, &[b"http/1.1"])
                            .map_err(|e| TransportError {
                                stage: "upstream_proxy",
                                message: format!("HTTPS proxy TLS config error: {e}"),
                            })?;
                    let proxy_sni = ServerName::try_from(p_host.to_string()).map_err(|_| {
                        TransportError {
                            stage: "upstream_proxy",
                            message: format!("invalid HTTPS proxy SNI '{p_host}'"),
                        }
                    })?;
                    let proxy_tls_stream = TlsConnector::from(proxy_tls_cfg)
                        .connect(proxy_sni, tcp)
                        .await
                        .map_err(|e| TransportError {
                            stage: "upstream_proxy",
                            message: format!(
                                "TLS handshake to HTTPS upstream proxy {p_host}:{p_port} failed: {e}"
                            ),
                        })?;
                    let tunneled = http_connect_tunnel(
                        Box::new(proxy_tls_stream),
                        &effective_connect_host,
                        endpoint.port,
                        &route,
                    )
                    .await?;
                    transforms.push(format!("route:https_proxy:{p_host}:{p_port}"));
                    Ok(TcpConnected {
                        stream: tunneled,
                        route_label: "https_proxy".to_string(),
                        connected_addr: addr.to_string(),
                        transforms,
                    })
                }
                UpstreamKind::Socks5 => {
                    let (tcp, addr) =
                        dial_tcp_with_pref(p_host, p_port, routing.ip_preference).await?;
                    let tunneled = socks5_handshake(
                        tcp,
                        &effective_connect_host,
                        endpoint.port,
                        &route,
                        routing.ip_preference,
                    )
                    .await?;
                    transforms.push(format!("route:socks5:{p_host}:{p_port}"));
                    Ok(TcpConnected {
                        stream: tunneled,
                        route_label: "socks5".to_string(),
                        connected_addr: addr.to_string(),
                        transforms,
                    })
                }
                UpstreamKind::Socks4 => Err(TransportError {
                    stage: "routing",
                    message: "SOCKS4 is not supported; use socks5".to_string(),
                }),
                UpstreamKind::Direct => unreachable!(),
            }
        }
    }
}

/// Establish an end-to-end target connection (TCP/proxy tunnel + optional target TLS with
/// explicit SNI, target certificate verification / custom CA trust, host-scoped mTLS, and ALPN).
pub async fn connect_target(
    endpoint: &TargetEndpoint,
    routing: &RoutingConfig,
    fallback_upstream: Option<&str>,
) -> Result<ConnectedTarget, TransportError> {
    let tcp_conn = connect_target_tcp(endpoint, routing, fallback_upstream).await?;
    let mut transforms = tcp_conn.transforms;

    if !endpoint.use_tls {
        return Ok(ConnectedTarget {
            stream: tcp_conn.stream,
            route_label: tcp_conn.route_label,
            connected_addr: tcp_conn.connected_addr,
            sni_used: None,
            mtls_profile: None,
            negotiated_alpn: None,
            peer_cert_sha256: None,
            transforms,
        });
    }

    let sni_host = endpoint
        .sni_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&endpoint.host)
        .to_string();
    if endpoint
        .sni_override
        .as_deref()
        .map(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case(&endpoint.host))
        .unwrap_or(false)
    {
        transforms.push(format!("tls.sni:{sni_host}"));
    }

    let mtls = routing.select_mtls_profile(&endpoint.host, endpoint.port);
    let mtls_name = mtls.map(|m| {
        if m.name.is_empty() {
            m.id.clone()
        } else {
            m.name.clone()
        }
    });
    if let Some(ref name) = mtls_name {
        transforms.push(format!("tls.mtls:{name}"));
    }

    let alpn_refs: Vec<&[u8]> = if endpoint.alpn_protocols.is_empty() {
        vec![b"http/1.1"]
    } else {
        endpoint
            .alpn_protocols
            .iter()
            .map(|v| v.as_slice())
            .collect()
    };

    let tls_cfg = build_upstream_tls_config_for_target(&routing.tls_trust, mtls, &alpn_refs)
        .map_err(|e| TransportError {
            stage: "upstream_tls",
            message: format!("target TLS config failed: {e}"),
        })?;
    let server_name = ServerName::try_from(sni_host.clone()).map_err(|_| TransportError {
        stage: "upstream_tls",
        message: format!("invalid TLS SNI '{sni_host}'"),
    })?;

    let timeout_dur = Duration::from_millis(routing.connect_timeout_ms.max(100));
    let tls_stream = tokio::time::timeout(
        timeout_dur,
        TlsConnector::from(tls_cfg).connect(server_name, tcp_conn.stream),
    )
    .await
    .map_err(|_| TransportError {
        stage: "timeout",
        message: format!(
            "target TLS handshake to {}:{} timed out after {}ms",
            endpoint.host, endpoint.port, routing.connect_timeout_ms
        ),
    })?
    .map_err(|e| TransportError {
        stage: "upstream_tls",
        message: format!("target TLS handshake failed for {sni_host}:{}: {e}", endpoint.port),
    })?;

    let negotiated_alpn = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|b| String::from_utf8_lossy(b).to_string());
    let peer_cert_sha256 = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| hex::encode(Sha256::digest(c.as_ref())));

    Ok(ConnectedTarget {
        stream: Box::new(tls_stream),
        route_label: tcp_conn.route_label,
        connected_addr: tcp_conn.connected_addr,
        sni_used: Some(sni_host),
        mtls_profile: mtls_name,
        negotiated_alpn,
        peer_cert_sha256,
        transforms,
    })
}
