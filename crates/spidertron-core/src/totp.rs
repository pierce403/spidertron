//! Time-based and counter-based one-time passwords (RFC 6238 and RFC 4226).

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OtpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl OtpAlgorithm {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().replace('-', "").as_str() {
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            other => Err(format!("unsupported algorithm '{other}'; expected sha1, sha256 or sha512")),
        }
    }
}

/// A one-time password configuration. The secret is raw key bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct OtpConfig {
    pub secret: Vec<u8>,
    pub digits: u32,
    pub period: u64,
    pub algorithm: OtpAlgorithm,
}

impl std::fmt::Debug for OtpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtpConfig")
            .field("secret", &"<redacted>")
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl OtpConfig {
    pub fn new(secret: Vec<u8>) -> Self {
        Self { secret, digits: 6, period: 30, algorithm: OtpAlgorithm::Sha1 }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.secret.is_empty() {
            return Err("the secret is empty".into());
        }
        if !(6..=10).contains(&self.digits) {
            return Err(format!("digits must be 6 to 10, not {}", self.digits));
        }
        if self.period == 0 || self.period > 86_400 {
            return Err(format!("period must be 1 to 86400 seconds, not {}", self.period));
        }
        Ok(())
    }

    /// The TOTP code at `unix_time`, shifted by `step_offset` time steps.
    pub fn totp_at(&self, unix_time: u64, step_offset: i64) -> Result<String, String> {
        self.validate()?;
        let counter = (unix_time / self.period) as i64 + step_offset;
        if counter < 0 {
            return Err("the time step is before the epoch".into());
        }
        Ok(hotp(&self.secret, counter as u64, self.digits, self.algorithm))
    }

    /// Seconds until the code for `unix_time` changes.
    pub fn seconds_remaining(&self, unix_time: u64) -> u64 {
        self.period - unix_time % self.period.max(1)
    }
}

/// HOTP (RFC 4226) with dynamic truncation, for any of the three hash functions.
pub fn hotp(secret: &[u8], counter: u64, digits: u32, algorithm: OtpAlgorithm) -> String {
    let message = counter.to_be_bytes();
    let digest: Vec<u8> = match algorithm {
        OtpAlgorithm::Sha1 => {
            let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).expect("HMAC takes any key length");
            mac.update(&message);
            mac.finalize().into_bytes().to_vec()
        }
        OtpAlgorithm::Sha256 => {
            let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).expect("HMAC takes any key length");
            mac.update(&message);
            mac.finalize().into_bytes().to_vec()
        }
        OtpAlgorithm::Sha512 => {
            let mut mac = Hmac::<sha2::Sha512>::new_from_slice(secret).expect("HMAC takes any key length");
            mac.update(&message);
            mac.finalize().into_bytes().to_vec()
        }
    };
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulus = 10u64.pow(digits);
    format!("{:0width$}", u64::from(binary) % modulus, width = digits as usize)
}

/// Decode a Base32 seed as authenticator apps show it: any case, spaces and hyphens ignored,
/// padding optional.
pub fn decode_base32_seed(seed: &str) -> Result<Vec<u8>, String> {
    let compact: String = seed.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    crate::codec_ext::base32_decode(compact.as_bytes()).map_err(|_| "the seed is not valid Base32".to_string())
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Some(b) = std::str::from_utf8(&bytes[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse an `otpauth://totp/...` URI. Only TOTP URIs are accepted.
pub fn parse_otpauth_uri(uri: &str) -> Result<OtpConfig, String> {
    let rest = uri
        .trim()
        .strip_prefix("otpauth://")
        .ok_or_else(|| "not an otpauth:// URI".to_string())?;
    let (kind, rest) = rest.split_once('/').ok_or_else(|| "the otpauth URI has no label".to_string())?;
    if !kind.eq_ignore_ascii_case("totp") {
        return Err(format!("only otpauth://totp URIs are supported, not {kind}"));
    }
    let query = rest.split_once('?').map(|(_, q)| q).unwrap_or("");
    let mut config = OtpConfig::new(Vec::new());
    let mut secret = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = percent_decode(value);
        match key.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(decode_base32_seed(&value)?),
            "digits" => config.digits = value.parse().map_err(|_| "digits in the URI is not a number".to_string())?,
            "period" => config.period = value.parse().map_err(|_| "period in the URI is not a number".to_string())?,
            "algorithm" => config.algorithm = OtpAlgorithm::parse(&value)?,
            _ => {}
        }
    }
    config.secret = secret.ok_or_else(|| "the otpauth URI has no secret".to_string())?;
    config.validate()?;
    Ok(config)
}

/// Read a seed that is either an otpauth URI or a Base32 string.
pub fn config_from_seed(seed: &str) -> Result<OtpConfig, String> {
    let trimmed = seed.trim();
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        parse_otpauth_uri(trimmed)
    } else {
        let config = OtpConfig::new(decode_base32_seed(trimmed)?);
        config.validate()?;
        Ok(config)
    }
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hotp_matches_rfc4226_appendix_d() {
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489",
        ];
        for (counter, code) in expected.iter().enumerate() {
            assert_eq!(hotp(b"12345678901234567890", counter as u64, 6, OtpAlgorithm::Sha1), *code);
        }
    }

    #[test]
    fn totp_matches_rfc6238_appendix_b() {
        let sha1 = OtpConfig { secret: b"12345678901234567890".to_vec(), digits: 8, period: 30, algorithm: OtpAlgorithm::Sha1 };
        let sha256 = OtpConfig { secret: b"12345678901234567890123456789012".to_vec(), algorithm: OtpAlgorithm::Sha256, ..sha1.clone() };
        let sha512 = OtpConfig {
            secret: b"1234567890123456789012345678901234567890123456789012345678901234".to_vec(),
            algorithm: OtpAlgorithm::Sha512,
            ..sha1.clone()
        };
        for (time, a, b, c) in [
            (59u64, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ] {
            assert_eq!(sha1.totp_at(time, 0).unwrap(), a, "sha1 at {time}");
            assert_eq!(sha256.totp_at(time, 0).unwrap(), b, "sha256 at {time}");
            assert_eq!(sha512.totp_at(time, 0).unwrap(), c, "sha512 at {time}");
        }
        assert_eq!(sha1.totp_at(89, -1).unwrap(), sha1.totp_at(59, 0).unwrap());
        assert_eq!(sha1.seconds_remaining(59), 1);
    }

    #[test]
    fn seeds_and_uris_parse_like_authenticator_apps() {
        // Base32 of "12345678901234567890".
        let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(decode_base32_seed(seed).unwrap(), b"12345678901234567890");
        assert_eq!(decode_base32_seed("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq").unwrap(), b"12345678901234567890");
        let uri = format!("otpauth://totp/Example:alice%40example.test?secret={seed}&issuer=Example&digits=8&period=30&algorithm=SHA1");
        let config = parse_otpauth_uri(&uri).unwrap();
        assert_eq!(config.totp_at(59, 0).unwrap(), "94287082");
        assert!(!format!("{config:?}").contains("1234567890"), "Debug must not show the secret");
        assert!(parse_otpauth_uri("otpauth://hotp/x?secret=GEZDGNBV&counter=1").is_err());
        assert!(parse_otpauth_uri("otpauth://totp/x?issuer=nosecret").is_err());
        assert!(config_from_seed("not base32!").is_err());
        assert!(OtpConfig { digits: 5, ..config.clone() }.totp_at(0, 0).is_err());
    }
}
