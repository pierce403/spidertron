use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, ServerConfig, SignatureScheme};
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

pub struct CertificateAuthority {
    ca_cert_pem: String,
    ca_cert_der: Vec<u8>,
    ca_cert: Certificate,
    ca_key: KeyPair,
    leaf_cache: RwLock<HashMap<String, Arc<ServerConfig>>>,
}

impl CertificateAuthority {
    /// Load persisted local Root CA from `ProjectStore`, or generate and persist a fresh Root CA.
    pub fn load_or_create(store: &dyn ProjectStore) -> Result<Self, CaError> {
        ensure_crypto_provider();

        if let (Some(cert_pem), Some(key_pem)) = (
            store.get_meta(META_CA_CERT_PEM).map_err(|e| CaError::Store(e.to_string()))?,
            store.get_meta(META_CA_KEY_PEM).map_err(|e| CaError::Store(e.to_string()))?,
        ) {
            if let Ok(ca) = Self::from_pem(&cert_pem, &key_pem) {
                return Ok(ca);
            }
        }

        let ca = Self::generate_new()?;
        store
            .set_meta(META_CA_CERT_PEM, &ca.ca_cert_pem)
            .map_err(|e| CaError::Store(e.to_string()))?;
        store
            .set_meta(META_CA_KEY_PEM, &ca.ca_key.serialize_pem())
            .map_err(|e| CaError::Store(e.to_string()))?;
        Ok(ca)
    }

    pub fn generate_new() -> Result<Self, CaError> {
        ensure_crypto_provider();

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

        Ok(Self {
            ca_cert_pem,
            ca_cert_der,
            ca_cert,
            ca_key,
            leaf_cache: RwLock::new(HashMap::new()),
        })
    }

    fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, CaError> {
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

        Ok(Self {
            ca_cert_pem: cert_pem.to_string(),
            ca_cert_der: parsed_der,
            ca_cert,
            ca_key,
            leaf_cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.ca_cert_der
    }

    /// Return a cached `rustls::ServerConfig` with a leaf certificate signed for `host`.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, CaError> {
        let normalized = host.trim().to_ascii_lowercase();
        if let Ok(cache) = self.leaf_cache.read() {
            if let Some(cfg) = cache.get(&normalized) {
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
        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| CaError::CertGen(e.to_string()))?;

        let cert_chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            CertificateDer::from(self.ca_cert_der.clone()),
        ];
        let key_der = PrivateKeyDer::try_from(leaf_key.serialize_der())
            .map_err(|e| CaError::Tls(format!("leaf private key der: {e}")))?;

        let mut server_cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .map_err(|e| CaError::Tls(e.to_string()))?;
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let arc_cfg = Arc::new(server_cfg);

        if let Ok(mut cache) = self.leaf_cache.write() {
            cache.insert(normalized, Arc::clone(&arc_cfg));
        }
        Ok(arc_cfg)
    }
}

pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Build an upstream TLS client configuration suitable for security testing
/// (accepts self-signed / lab certificates on target hosts, matching Burp/Caido behavior).
pub fn build_upstream_tls_config() -> Arc<ClientConfig> {
    ensure_crypto_provider();
    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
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
    fn generates_persists_and_caches_leaf_certs() {
        let store = SqliteStore::open_in_memory().unwrap();
        let ca1 = CertificateAuthority::load_or_create(&store).unwrap();
        assert!(ca1.cert_pem().contains("BEGIN CERTIFICATE"));
        assert!(!ca1.cert_der().is_empty());

        let ca2 = CertificateAuthority::load_or_create(&store).unwrap();
        assert_eq!(ca1.cert_pem(), ca2.cert_pem());

        let cfg_a = ca2.server_config_for_host("example.local").unwrap();
        let cfg_b = ca2.server_config_for_host("EXAMPLE.LOCAL").unwrap();
        assert!(Arc::ptr_eq(&cfg_a, &cfg_b));

        let _ip_cfg = ca2.server_config_for_host("127.0.0.1").unwrap();
    }
}
