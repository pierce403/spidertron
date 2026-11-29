use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, ServerConfig,
    SignatureScheme,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spidertron_core::routing::{MtlsClientProfile, TlsTrustPolicy};
use spidertron_store::ProjectStore;
use std::collections::HashMap;
use std::io::Cursor;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use thiserror::Error;

const META_CA_CERT_PEM: &str = "ca_cert_pem";
const META_CA_KEY_PEM: &str = "ca_key_pem";

#[derive(Debug, Error)]
pub enum CaError {
    #[error("certificate generation failed: {0}")]
    CertGen(String),
    #[error("tls config failed: {0}")]
    Tls(String),
    #[error("store error: {0}")]
    Store(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaInfo {
    pub sha256_fingerprint: String,
    pub cert_der_len: usize,
    pub cached_leaf_count: usize,
    pub cert_pem: String,
}

struct CaState {
    ca_cert_pem: String,
    ca_cert_der: Vec<u8>,
    ca_cert: Certificate,
    ca_key: KeyPair,
}

pub struct CertificateAuthority {
    state: RwLock<CaState>,
    leaf_cache: RwLock<HashMap<(String, Vec<Vec<u8>>), Arc<ServerConfig>>>,
}

impl CertificateAuthority {
    /// Load persisted local Root CA from `ProjectStore`, or generate and persist a fresh Root CA.
    pub fn load_or_create(store: &dyn ProjectStore) -> Result<Self, CaError> {
        ensure_crypto_provider();

        if let (Some(cert_pem), Some(key_pem)) = (
            store
                .get_meta(META_CA_CERT_PEM)
                .map_err(|e| CaError::Store(e.to_string()))?,
            store
                .get_meta(META_CA_KEY_PEM)
                .map_err(|e| CaError::Store(e.to_string()))?,
        ) {
            if let Ok(state) = Self::state_from_pem(&cert_pem, &key_pem) {
                return Ok(Self {
                    state: RwLock::new(state),
                    leaf_cache: RwLock::new(HashMap::new()),
                });
            }
        }

        let state = Self::generate_state()?;
        store
            .set_meta(META_CA_CERT_PEM, &state.ca_cert_pem)
            .map_err(|e| CaError::Store(e.to_string()))?;
        store
            .set_meta(META_CA_KEY_PEM, &state.ca_key.serialize_pem())
            .map_err(|e| CaError::Store(e.to_string()))?;
        Ok(Self {
            state: RwLock::new(state),
            leaf_cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn generate_new() -> Result<Self, CaError> {
        ensure_crypto_provider();
        let state = Self::generate_state()?;
        Ok(Self {
            state: RwLock::new(state),
            leaf_cache: RwLock::new(HashMap::new()),
        })
    }

    fn generate_state() -> Result<CaState, CaError> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Spidertron Local Proxy CA");
        dn.push(DnType::OrganizationName, "Spidertron");
        params.distinguished_name = dn;

        let ca_key = KeyPair::generate().map_err(|e| CaError::CertGen(e.to_string()))?;
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| CaError::CertGen(e.to_string()))?;
        let ca_cert_pem = ca_cert.pem();
        let ca_cert_der = ca_cert.der().to_vec();

        Ok(CaState {
            ca_cert_pem,
            ca_cert_der,
            ca_cert,
            ca_key,
        })
    }

    fn state_from_pem(cert_pem: &str, key_pem: &str) -> Result<CaState, CaError> {
        let ca_key = KeyPair::from_pem(key_pem).map_err(|e| CaError::CertGen(e.to_string()))?;
        let params = CertificateParams::from_ca_cert_pem(cert_pem)
            .map_err(|e| CaError::CertGen(e.to_string()))?;
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| CaError::CertGen(e.to_string()))?;

        // Parse original DER so clients trusting the exported PEM match the persisted certificate bytes
        let mut cursor = Cursor::new(cert_pem.as_bytes());
        let parsed_der = rustls_pemfile::certs(&mut cursor)
            .next()
            .and_then(|r| r.ok())
            .map(|c| c.to_vec())
            .unwrap_or_else(|| ca_cert.der().to_vec());

        Ok(CaState {
            ca_cert_pem: cert_pem.to_string(),
            ca_cert_der: parsed_der,
            ca_cert,
            ca_key,
        })
    }

    /// Replace the active Root CA with an operator-supplied PEM cert & key, persisting to `store`
    /// and invalidating all cached leaf certificates immediately.
    pub fn import_pem(
        &self,
        store: &dyn ProjectStore,
        cert_pem: &str,
        key_pem: &str,
    ) -> Result<CaInfo, CaError> {
        let next = Self::state_from_pem(cert_pem, key_pem)?;
        store
            .set_meta(META_CA_CERT_PEM, &next.ca_cert_pem)
            .map_err(|e| CaError::Store(e.to_string()))?;
        store
            .set_meta(META_CA_KEY_PEM, key_pem)
            .map_err(|e| CaError::Store(e.to_string()))?;
        *self.state.write().unwrap() = next;
        self.leaf_cache.write().unwrap().clear();
        Ok(self.info())
    }

    /// Generate and persist a brand-new Root CA, clearing all cached leaf certificates.
    pub fn rotate(&self, store: &dyn ProjectStore) -> Result<CaInfo, CaError> {
        let next = Self::generate_state()?;
        store
            .set_meta(META_CA_CERT_PEM, &next.ca_cert_pem)
            .map_err(|e| CaError::Store(e.to_string()))?;
        store
            .set_meta(META_CA_KEY_PEM, &next.ca_key.serialize_pem())
            .map_err(|e| CaError::Store(e.to_string()))?;
        *self.state.write().unwrap() = next;
        self.leaf_cache.write().unwrap().clear();
        Ok(self.info())
    }

    pub fn cert_pem(&self) -> String {
        self.state.read().unwrap().ca_cert_pem.clone()
    }

    pub fn cert_der(&self) -> Vec<u8> {
        self.state.read().unwrap().ca_cert_der.clone()
    }

    pub fn info(&self) -> CaInfo {
        let st = self.state.read().unwrap();
        let cached_leaf_count = self.leaf_cache.read().unwrap().len();
        CaInfo {
            sha256_fingerprint: hex::encode(Sha256::digest(&st.ca_cert_der)),
            cert_der_len: st.ca_cert_der.len(),
            cached_leaf_count,
            cert_pem: st.ca_cert_pem.clone(),
        }
    }

    /// Return a cached `rustls::ServerConfig` with a leaf certificate signed for `host`
    /// advertising HTTP/1.1 ALPN.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, CaError> {
        self.server_config_for_host_with_alpn(host, &[b"http/1.1"])
    }

    /// Return a cached `rustls::ServerConfig` with a leaf certificate signed for `host`
    /// and the requested ALPN protocol list (e.g. `[b"h2", b"http/1.1"]`).
    pub fn server_config_for_host_with_alpn(
        &self,
        host: &str,
        alpn: &[&[u8]],
    ) -> Result<Arc<ServerConfig>, CaError> {
        let normalized = host.trim().to_ascii_lowercase();
        let alpn_vec: Vec<Vec<u8>> = alpn.iter().map(|p| p.to_vec()).collect();
        let cache_key = (normalized.clone(), alpn_vec.clone());
        if let Ok(cache) = self.leaf_cache.read() {
            if let Some(cfg) = cache.get(&cache_key) {
                return Ok(Arc::clone(cfg));
            }
        }

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, normalized.clone());
        params.distinguished_name = dn;

        if let Ok(ip) = normalized.parse::<IpAddr>() {
            params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else if let Ok(dns) = normalized.clone().try_into() {
            params.subject_alt_names = vec![SanType::DnsName(dns)];
        }

        let leaf_key = KeyPair::generate().map_err(|e| CaError::CertGen(e.to_string()))?;
        let (cert_chain, key_der) = {
            let st = self.state.read().unwrap();
            let leaf_cert = params
                .signed_by(&leaf_key, &st.ca_cert, &st.ca_key)
                .map_err(|e| CaError::CertGen(e.to_string()))?;
            let chain = vec![
                CertificateDer::from(leaf_cert.der().to_vec()),
                CertificateDer::from(st.ca_cert_der.clone()),
            ];
            let kder = PrivateKeyDer::try_from(leaf_key.serialize_der())
                .map_err(|e| CaError::Tls(format!("leaf private key der: {e}")))?;
            (chain, kder)
        };

        let mut server_cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .map_err(|e| CaError::Tls(e.to_string()))?;
        server_cfg.alpn_protocols = alpn_vec;
        let arc_cfg = Arc::new(server_cfg);

        if let Ok(mut cache) = self.leaf_cache.write() {
            cache.insert(cache_key, Arc::clone(&arc_cfg));
        }
        Ok(arc_cfg)
    }
}

pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Build default upstream TLS client configuration suitable for security testing
/// (accepts self-signed / lab certificates on target hosts, matching Burp/Caido behavior).
pub fn build_upstream_tls_config() -> Arc<ClientConfig> {
    build_upstream_tls_config_for_target(&TlsTrustPolicy::default(), None, &[b"http/1.1"])
        .expect("default upstream TLS config is infallible")
}

/// Build an upstream TLS client configuration honoring target trust verification
/// (`verify_upstream_certs` + WebPKI + custom CA PEMs), optional host-scoped mTLS client
/// certificate, and configurable ALPN protocol advertisement.
pub fn build_upstream_tls_config_for_target(
    trust: &TlsTrustPolicy,
    mtls: Option<&MtlsClientProfile>,
    alpn: &[&[u8]],
) -> Result<Arc<ClientConfig>, CaError> {
    ensure_crypto_provider();

    let client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> =
        if let Some(profile) = mtls {
            let mut cert_cur = Cursor::new(profile.cert_pem.as_bytes());
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cur)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| CaError::Tls(format!("mTLS '{}' cert PEM: {e}", profile.name)))?;
            if certs.is_empty() {
                return Err(CaError::Tls(format!(
                    "mTLS '{}' contains no PEM certificates",
                    profile.name
                )));
            }
            let mut key_cur = Cursor::new(profile.key_pem.as_bytes());
            let key = rustls_pemfile::private_key(&mut key_cur)
                .map_err(|e| CaError::Tls(format!("mTLS '{}' key PEM: {e}", profile.name)))?
                .ok_or_else(|| {
                    CaError::Tls(format!("mTLS '{}' contains no private key", profile.name))
                })?;
            Some((certs, key))
        } else {
            None
        };

    let mut cfg = if trust.verify_upstream_certs {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for (idx, ca_pem) in trust.custom_ca_pems.iter().enumerate() {
            let mut cur = Cursor::new(ca_pem.as_bytes());
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cur)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| CaError::Tls(format!("custom trust CA #{idx}: {e}")))?;
            for c in certs {
                roots
                    .add(c)
                    .map_err(|e| CaError::Tls(format!("custom trust CA #{idx} invalid: {e}")))?;
            }
        }
        let builder = ClientConfig::builder().with_root_certificates(roots);
        match client_auth {
            Some((certs, key)) => builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| CaError::Tls(format!("mTLS client auth: {e}")))?,
            None => builder.with_no_client_auth(),
        }
    } else {
        let builder = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert));
        match client_auth {
            Some((certs, key)) => builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| CaError::Tls(format!("mTLS client auth: {e}")))?,
            None => builder.with_no_client_auth(),
        }
    };

    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct AcceptAnyServerCert;

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spidertron_store::SqliteStore;

    #[test]
    fn generates_persists_rotates_and_caches_leaf_certs() {
        let store = SqliteStore::open_in_memory().unwrap();
        let ca1 = CertificateAuthority::load_or_create(&store).unwrap();
        assert!(ca1.cert_pem().contains("BEGIN CERTIFICATE"));
        assert!(!ca1.cert_der().is_empty());

        let ca2 = CertificateAuthority::load_or_create(&store).unwrap();
        assert_eq!(ca1.cert_pem(), ca2.cert_pem());

        let cfg_a = ca2.server_config_for_host("example.local").unwrap();
        let cfg_b = ca2.server_config_for_host("EXAMPLE.LOCAL").unwrap();
        assert!(Arc::ptr_eq(&cfg_a, &cfg_b));

        let old_fp = ca2.info().sha256_fingerprint;
        let rotated = ca2.rotate(&store).unwrap();
        assert_ne!(old_fp, rotated.sha256_fingerprint);
        assert_eq!(rotated.cached_leaf_count, 0);

        let _ip_cfg = ca2.server_config_for_host("127.0.0.1").unwrap();
    }
}
