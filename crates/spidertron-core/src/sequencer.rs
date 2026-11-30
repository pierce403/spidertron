use crate::codec::{apply_single, CodecOp, DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use flate2::read::DeflateDecoder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Read;

pub const SEQUENCER_STATISTICAL_CAVEAT: &str = "Statistical randomness diagnostics detect bias, constant positions, duplicates, and sequential patterns, but cannot prove cryptographic unpredictability.";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TokenDecodeMode {
    #[default]
    Raw,
    Hex,
    Base64,
    Base64Url,
    UrlDecode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PositionStats {
    pub index: usize,
    pub distinct_values: usize,
    pub shannon_entropy_bits: f64,
    pub top_byte_ratio: f64,
    pub is_constant: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequencerReport {
    pub total_samples: usize,
    pub decoded_samples: usize,
    pub decode_failures: usize,
    pub unique_samples: usize,
    pub duplicate_count: usize,
    pub min_len: usize,
    pub max_len: usize,
    pub effective_shannon_bits: f64,
    pub bit_ones_ratio: f64,
    pub bit_monobit_chi_sq: f64,
    pub bit_runs_ratio: f64,
    pub sequential_numeric_detected: bool,
    pub classification: String,
    pub warnings: Vec<String>,
    pub caveat: String,
    pub positions: Vec<PositionStats>,
}

fn decode_sample(raw: &str, mode: TokenDecodeMode) -> Result<Vec<u8>, String> {
    match mode {
        TokenDecodeMode::Raw => Ok(raw.as_bytes().to_vec()),
        TokenDecodeMode::Hex => hex::decode(raw.trim()).map_err(|e| e.to_string()),
        TokenDecodeMode::Base64 => STANDARD.decode(raw.trim()).map_err(|e| e.to_string()),
        TokenDecodeMode::Base64Url => URL_SAFE_NO_PAD
            .decode(raw.trim().trim_end_matches('='))
            .map_err(|e| e.to_string()),
        TokenDecodeMode::UrlDecode => apply_single(raw.as_bytes(), &CodecOp::UrlDecode)
            .map_err(|e| e.to_string()),
    }
}

/// Analyze a collection of raw token samples for statistical entropy, character/byte distribution,
/// monobit balance, run transitions, duplicates, constant positions, and sequential drift.
pub fn analyze_tokens(samples: &[String], decode_mode: TokenDecodeMode) -> SequencerReport {
    let total_samples = samples.len();
    let mut warnings = Vec::new();
    let mut unique_set: HashSet<&str> = HashSet::new();
    for s in samples {
        unique_set.insert(s.as_str());
    }
    let unique_samples = unique_set.len();
    let duplicate_count = total_samples.saturating_sub(unique_samples);
    if duplicate_count > 0 {
        warnings.push(format!(
            "detected {duplicate_count} duplicate token(s) out of {total_samples} samples"
        ));
    }
    if total_samples < 50 {
        warnings.push(format!(
            "small sample size ({total_samples} < 50): statistical confidence is limited"
        ));
    }

    let mut decoded: Vec<Vec<u8>> = Vec::with_capacity(total_samples);
    let mut decode_failures = 0usize;
    for s in samples {
        match decode_sample(s, decode_mode) {
            Ok(b) => decoded.push(b),
            Err(_) => decode_failures += 1,
        }
    }
    if decode_failures > 0 {
        warnings.push(format!(
            "{decode_failures} sample(s) failed {:?} decoding and were excluded from byte analysis",
            decode_mode
        ));
    }

    if decoded.is_empty() {
        return SequencerReport {
            total_samples,
            decoded_samples: 0,
            decode_failures,
            unique_samples,
            duplicate_count,
            min_len: 0,
            max_len: 0,
            effective_shannon_bits: 0.0,
            bit_ones_ratio: 0.0,
            bit_monobit_chi_sq: 0.0,
            bit_runs_ratio: 0.0,
            sequential_numeric_detected: false,
            classification: "insufficient_samples".into(),
            warnings,
            caveat: SEQUENCER_STATISTICAL_CAVEAT.into(),
            positions: Vec::new(),
        };
    }

    let min_len = decoded.iter().map(|b| b.len()).min().unwrap_or(0);
    let max_len = decoded.iter().map(|b| b.len()).max().unwrap_or(0);
    if min_len != max_len {
        warnings.push(format!(
            "variable token byte length ({min_len}..{max_len} bytes): possible truncation or padding difference"
        ));
    }

    // Check for monotonic/sequential numeric suffix or integer progression
    let mut numeric_vals: Vec<i128> = Vec::new();
    for s in samples {
        let digits: String = s.chars().rev().take_while(|c| c.is_ascii_digit()).collect();
        let rev: String = digits.chars().rev().collect();
        if let Ok(v) = rev.parse::<i128>() {
            numeric_vals.push(v);
        }
    }
    let sequential_numeric_detected = if numeric_vals.len() >= 5 {
        let mut mono_inc = 0usize;
        for w in numeric_vals.windows(2) {
            if w[1] > w[0] && (w[1] - w[0]) <= 1000 {
                mono_inc += 1;
            }
        }
        mono_inc * 100 / (numeric_vals.len() - 1) >= 80
    } else {
        false
    };
    if sequential_numeric_detected {
        warnings.push("strong monotonic/sequential numeric progression detected".into());
    }

    // Per-position Shannon entropy (cap display analysis at 256 byte positions)
    let inspect_len = max_len.min(256);
    let mut positions = Vec::with_capacity(inspect_len);
    let mut effective_shannon_bits = 0.0f64;
    let mut constant_count = 0usize;

    for pos in 0..inspect_len {
        let mut counts: HashMap<u8, usize> = HashMap::new();
        let mut present = 0usize;
        for tok in &decoded {
            if let Some(&b) = tok.get(pos) {
                *counts.entry(b).or_insert(0) += 1;
                present += 1;
            }
        }
        if present == 0 {
            continue;
        }
        let mut ent = 0.0f64;
        let mut max_c = 0usize;
        for &c in counts.values() {
            max_c = max_c.max(c);
            let p = (c as f64) / (present as f64);
            if p > 0.0 {
                ent -= p * p.log2();
            }
        }
        let is_constant = counts.len() <= 1;
        if is_constant {
            constant_count += 1;
        }
        effective_shannon_bits += ent;
        positions.push(PositionStats {
            index: pos,
            distinct_values: counts.len(),
            shannon_entropy_bits: (ent * 1000.0).round() / 1000.0,
            top_byte_ratio: ((max_c as f64 / present as f64) * 1000.0).round() / 1000.0,
            is_constant,
        });
    }
    if constant_count > 0 {
        warnings.push(format!(
            "{constant_count} of {inspect_len} byte position(s) are completely constant across samples"
        ));
    }

    // Bit-level monobit and transition runs test across all non-constant byte positions
    let mut ones = 0u64;
    let mut total_bits = 0u64;
    let mut transitions = 0u64;
    let mut prev_bit: Option<u8> = None;

    for tok in &decoded {
        for (idx, &b) in tok.iter().take(inspect_len).enumerate() {
            if positions.get(idx).map(|p| p.is_constant).unwrap_or(false) {
                continue;
            }
            for shift in 0..8 {
                let bit = (b >> shift) & 1;
                if bit == 1 {
                    ones += 1;
                }
                if let Some(pb) = prev_bit {
                    if pb != bit {
                        transitions += 1;
                    }
                }
                prev_bit = Some(bit);
                total_bits += 1;
            }
        }
    }

    let bit_ones_ratio = if total_bits > 0 {
        (ones as f64) / (total_bits as f64)
    } else {
        0.0
    };
    let expected_ones = (total_bits as f64) * 0.5;
    let bit_monobit_chi_sq = if expected_ones > 0.0 {
        let diff = (ones as f64) - expected_ones;
        2.0 * (diff * diff) / expected_ones
    } else {
        0.0
    };
    let bit_runs_ratio = if total_bits > 1 {
        (transitions as f64) / ((total_bits - 1) as f64)
    } else {
        0.0
    };

    let classification = if decoded.len() < 10 {
        "insufficient_samples"
    } else if sequential_numeric_detected
        || (duplicate_count > 0 && (duplicate_count * 10 >= total_samples))
        || effective_shannon_bits < 24.0
    {
        "critically_biased"
    } else if effective_shannon_bits < 64.0 {
        "low_entropy"
    } else if effective_shannon_bits < 100.0 {
        "moderate"
    } else {
        "high_statistical_entropy"
    };

    SequencerReport {
        total_samples,
        decoded_samples: decoded.len(),
        decode_failures,
        unique_samples,
        duplicate_count,
        min_len,
        max_len,
        effective_shannon_bits: (effective_shannon_bits * 100.0).round() / 100.0,
        bit_ones_ratio: (bit_ones_ratio * 10000.0).round() / 10000.0,
        bit_monobit_chi_sq: (bit_monobit_chi_sq * 1000.0).round() / 1000.0,
        bit_runs_ratio: (bit_runs_ratio * 10000.0).round() / 10000.0,
        sequential_numeric_detected,
        classification: classification.into(),
        warnings,
        caveat: SEQUENCER_STATISTICAL_CAVEAT.into(),
        positions,
    }
}

// --- JWT (JWS & JWE) Inspection + Pure-Rust RFC 2104 HMAC-SHA256 Verification ---

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let mut h = Sha256::new();
        h.update(key);
        k_block[..32].copy_from_slice(&h.finalize());
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtInspection {
    pub format: String, // "jws" | "jwe" | "invalid"
    pub format_valid: bool,
    pub alg: Option<String>,
    pub typ: Option<String>,
    pub kid: Option<String>,
    pub header: Option<serde_json::Value>,
    pub claims: Option<serde_json::Value>,
    pub signature_present: bool,
    /// Mathematical verification status (`None` if no key provided or algorithm unsupported locally).
    pub signature_verified: Option<bool>,
    /// Explicitly separate from server-side acceptance!
    pub server_acceptance: String,
    pub is_expired: Option<bool>,
    pub observations: Vec<String>,
    pub alg_none_variant: Option<String>,
}

pub fn inspect_jwt(token: &str, hmac_secret: Option<&str>) -> JwtInspection {
    let trimmed = token.trim().strip_prefix("Bearer ").unwrap_or(token.trim()).trim();
    let parts: Vec<&str> = trimmed.split('.').collect();
    let mut observations = Vec::new();

    if parts.len() == 5 {
        let header_json = URL_SAFE_NO_PAD
            .decode(parts[0].trim_end_matches('='))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
        let alg = header_json
            .as_ref()
            .and_then(|h| h.get("alg"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let enc = header_json
            .as_ref()
            .and_then(|h| h.get("enc"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        if let Some(e) = enc {
            observations.push(format!("JWE content encryption algorithm: {e} (ciphertext opaque without decryption key)"));
        }
        return JwtInspection {
            format: "jwe".into(),
            format_valid: header_json.is_some(),
            alg,
            typ: header_json
                .as_ref()
                .and_then(|h| h.get("typ"))
                .and_then(|v| v.as_str())
                .map(str::to_string),
            kid: header_json
                .as_ref()
                .and_then(|h| h.get("kid"))
                .and_then(|v| v.as_str())
                .map(str::to_string),
            header: header_json,
            claims: None,
            signature_present: !parts[4].is_empty(),
            signature_verified: None,
            server_acceptance: "not_tested (inspection only)".into(),
            is_expired: None,
            observations,
            alg_none_variant: None,
        };
    }

    if parts.len() != 3 {
        return JwtInspection {
            format: "invalid".into(),
            format_valid: false,
            alg: None,
            typ: None,
            kid: None,
            header: None,
            claims: None,
            signature_present: false,
            signature_verified: None,
            server_acceptance: "not_tested (inspection only)".into(),
            is_expired: None,
            observations: vec![format!(
                "expected 3 dot-separated JWS segments or 5 JWE segments, found {}",
                parts.len()
            )],
            alg_none_variant: None,
        };
    }

    let header_json = URL_SAFE_NO_PAD
        .decode(parts[0].trim_end_matches('='))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let claims_json = URL_SAFE_NO_PAD
        .decode(parts[1].trim_end_matches('='))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let format_valid = header_json.is_some() && claims_json.is_some();

    let alg = header_json
        .as_ref()
        .and_then(|h| h.get("alg"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let typ = header_json
        .as_ref()
        .and_then(|h| h.get("typ"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let kid = header_json
        .as_ref()
        .and_then(|h| h.get("kid"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    if let Some(ref h) = header_json {
        if h.get("jku").is_some() || h.get("x5u").is_some() || h.get("jwk").is_some() {
            observations.push("header embeds key-location/JWK parameter (jku/x5u/jwk); verify server enforces strict allowlist".into());
        }
    }
    if alg.as_deref().map(|a| a.eq_ignore_ascii_case("none")).unwrap_or(false) {
        observations.push("JWT declares alg=none (unsigned token)".into());
    }
    let signature_present = !parts[2].is_empty();
    if !signature_present {
        observations.push("signature segment is empty".into());
    }

    let now_secs = crate::attribution::now_ms() / 1000;
    let is_expired = claims_json
        .as_ref()
        .and_then(|c| c.get("exp"))
        .and_then(|v| v.as_i64())
        .map(|exp| now_secs >= exp);

    let signature_verified = match (alg.as_deref(), hmac_secret) {
        (Some("HS256"), Some(secret)) => {
            let signing_input = format!("{}.{}", parts[0], parts[1]);
            let expected = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
            let expected_b64 = URL_SAFE_NO_PAD.encode(expected);
            let provided = parts[2].trim_end_matches('=');
            Some(expected_b64 == provided)
        }
        _ => None,
    };

    let alg_none_variant = if format_valid {
        let mut h_none = header_json.clone().unwrap_or_else(|| serde_json::json!({}));
        if let Some(obj) = h_none.as_object_mut() {
            obj.insert("alg".into(), serde_json::json!("none"));
        }
        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&h_none).unwrap_or_default());
        Some(format!("{h_b64}.{}.", parts[1]))
    } else {
        None
    };

    JwtInspection {
        format: "jws".into(),
        format_valid,
        alg,
        typ,
        kid,
        header: header_json,
        claims: claims_json,
        signature_present,
        signature_verified,
        server_acceptance: "not_tested (inspection only — modifying a token does not imply server acceptance)".into(),
        is_expired,
        observations,
        alg_none_variant,
    }
}

// --- SAML XML Structural Inspection (HTTP-POST Base64 & HTTP-Redirect DEFLATE+Base64) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlInspection {
    pub format_valid: bool,
    pub binding_detected: String,
    pub issuer: Option<String>,
    pub name_id: Option<String>,
    pub destination: Option<String>,
    pub assertion_count: usize,
    pub signature_count: usize,
    pub xml_preview: String,
    pub cryptographic_verification: String,
    pub server_acceptance: String,
    pub observations: Vec<String>,
}

pub fn inspect_saml(input: &str) -> SamlInspection {
    let trimmed = input.trim();
    let mut binding = "raw_xml".to_string();
    let xml = if trimmed.starts_with('<') {
        trimmed.to_string()
    } else {
        let candidate_b64 = if trimmed.contains('%') {
            apply_single(trimmed.as_bytes(), &CodecOp::UrlDecode)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_else(|| trimmed.to_string())
        } else {
            trimmed.to_string()
        };
        let cleaned: String = candidate_b64.chars().filter(|c| !c.is_whitespace()).collect();
        match STANDARD.decode(&cleaned) {
            Ok(raw_bytes) => {
                if raw_bytes.starts_with(b"<") || raw_bytes.starts_with(b"<?xml") {
                    binding = "http_post_base64".into();
                    String::from_utf8_lossy(&raw_bytes).to_string()
                } else {
                    // Try bounded raw DEFLATE (SAML HTTP-Redirect binding)
                    let mut dec = DeflateDecoder::new(&raw_bytes[..])
                        .take((DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES as u64) + 1);
                    let mut out = Vec::new();
                    if dec.read_to_end(&mut out).is_ok()
                        && out.len() <= DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES
                        && !out.is_empty()
                    {
                        binding = "http_redirect_deflate_base64".into();
                        String::from_utf8_lossy(&out).to_string()
                    } else {
                        return SamlInspection {
                            format_valid: false,
                            binding_detected: "unknown".into(),
                            issuer: None,
                            name_id: None,
                            destination: None,
                            assertion_count: 0,
                            signature_count: 0,
                            xml_preview: String::new(),
                            cryptographic_verification: "not_performed".into(),
                            server_acceptance: "not_tested".into(),
                            observations: vec!["input did not decode to valid XML or bounded DEFLATE SAML payload".into()],
                        };
                    }
                }
            }
            Err(_) => {
                return SamlInspection {
                    format_valid: false,
                    binding_detected: "unknown".into(),
                    issuer: None,
                    name_id: None,
                    destination: None,
                    assertion_count: 0,
                    signature_count: 0,
                    xml_preview: String::new(),
                    cryptographic_verification: "not_performed".into(),
                    server_acceptance: "not_tested".into(),
                    observations: vec!["input is neither XML nor Base64-encoded SAML".into()],
                };
            }
        }
    };

    let format_valid = xml.contains("<saml") || xml.contains("<Assertion") || xml.contains("<AuthnRequest") || xml.contains("<Response");
    let extract_tag = |tag: &str| -> Option<String> {
        let re = Regex::new(&format!(r"(?is)<(?:[a-z0-9_-]+:)?{tag}\b[^>]*>([^<]+)</(?:[a-z0-9_-]+:)?{tag}>")).ok()?;
        re.captures(&xml).and_then(|c| c.get(1)).map(|m| m.as_str().trim().to_string())
    };
    let issuer = extract_tag("Issuer");
    let name_id = extract_tag("NameID");
    let destination = Regex::new(r#"(?i)\bDestination="([^"]+)""#)
        .ok()
        .and_then(|re| re.captures(&xml))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string());
    let assertion_count = Regex::new(r"(?i)<(?:[a-z0-9_-]+:)?Assertion\b")
        .map(|re| re.find_iter(&xml).count())
        .unwrap_or(0);
    let signature_count = Regex::new(r"(?i)<(?:[a-z0-9_-]+:)?Signature\b")
        .map(|re| re.find_iter(&xml).count())
        .unwrap_or(0);

    let mut observations = Vec::new();
    if format_valid && signature_count == 0 {
        observations.push("no XML Signature element found in decoded SAML message".into());
    }
    if assertion_count > 1 {
        observations.push(format!(
            "multiple Assertion elements ({assertion_count}) present — review for XML Signature Wrapping (XSW) exposure"
        ));
    }

    SamlInspection {
        format_valid,
        binding_detected: binding,
        issuer,
        name_id,
        destination,
        assertion_count,
        signature_count,
        xml_preview: xml.chars().take(4096).collect(),
        cryptographic_verification: "not_performed (structural XML inspection only; XML-DSig verification requires trusted IdP certificate)".into(),
        server_acceptance: "not_tested".into(),
        observations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequencer_distinguishes_biased_sequential_tokens_from_pseudorandom_tokens() {
        // Biased sequential fixture with duplicates
        let mut biased: Vec<String> = (1000..1120).map(|i| format!("sess-{i}")).collect();
        biased.push("sess-1000".into());
        biased.push("sess-1001".into());
        let rep_bad = analyze_tokens(&biased, TokenDecodeMode::Raw);
        assert_eq!(rep_bad.classification, "critically_biased");
        assert!(rep_bad.sequential_numeric_detected);
        assert_eq!(rep_bad.duplicate_count, 2);
        assert!(rep_bad.caveat.contains("cannot prove cryptographic unpredictability"));

        // High-entropy pseudorandom fixture (deterministic xorshift64* -> 32 hex chars = 16 bytes)
        let mut state: u64 = 0x1234_5678_9abc_def0;
        let mut next_u64 = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        let random_hex: Vec<String> = (0..150)
            .map(|_| format!("{:016x}{:016x}", next_u64(), next_u64()))
            .collect();
        let rep_good = analyze_tokens(&random_hex, TokenDecodeMode::Hex);
        assert_eq!(rep_good.classification, "high_statistical_entropy");
        assert_eq!(rep_good.duplicate_count, 0);
        assert!(!rep_good.sequential_numeric_detected);
        assert!(rep_good.effective_shannon_bits > 95.0);
        assert!((rep_good.bit_ones_ratio - 0.5).abs() < 0.05);
        assert!(rep_good.caveat.contains("cannot prove"));
    }

    #[test]
    fn jwt_and_saml_inspection_separate_format_crypto_and_server_acceptance() {
        // Build valid HS256 JWT
        let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT","kid":"k1"}"#);
        let p = URL_SAFE_NO_PAD.encode(br#"{"sub":"alice","role":"user","exp":4102444800}"#);
        let sig = URL_SAFE_NO_PAD.encode(hmac_sha256(b"supersecret", format!("{h}.{p}").as_bytes()));
        let jwt = format!("{h}.{p}.{sig}");

        let ok = inspect_jwt(&jwt, Some("supersecret"));
        assert!(ok.format_valid);
        assert_eq!(ok.format, "jws");
        assert_eq!(ok.signature_verified, Some(true));
        assert_eq!(ok.is_expired, Some(false));
        assert!(ok.server_acceptance.contains("not_tested"));
        assert!(ok.alg_none_variant.as_deref().unwrap().ends_with('.'));

        let wrong = inspect_jwt(&jwt, Some("wrongkey"));
        assert_eq!(wrong.signature_verified, Some(false));

        // 5-part JWE
        let jwe_h = URL_SAFE_NO_PAD.encode(br#"{"alg":"RSA-OAEP","enc":"A256GCM"}"#);
        let jwe = format!("{jwe_h}.ek.iv.ct.tag");
        let jwe_rep = inspect_jwt(&jwe, None);
        assert_eq!(jwe_rep.format, "jwe");
        assert!(jwe_rep.format_valid);

        // SAML HTTP-POST Base64 fixture
        let saml_xml = r#"<samlp:Response Destination="https://sp.test/acs"><saml:Issuer>https://idp.test</saml:Issuer><saml:Assertion><saml:Subject><saml:NameID>alice@test</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>"#;
        let saml_b64 = STANDARD.encode(saml_xml.as_bytes());
        let saml_rep = inspect_saml(&saml_b64);
        assert!(saml_rep.format_valid);
        assert_eq!(saml_rep.binding_detected, "http_post_base64");
        assert_eq!(saml_rep.issuer.as_deref(), Some("https://idp.test"));
        assert_eq!(saml_rep.name_id.as_deref(), Some("alice@test"));
        assert_eq!(saml_rep.assertion_count, 1);
        assert_eq!(saml_rep.signature_count, 0);
        assert!(saml_rep.observations.iter().any(|o| o.contains("no XML Signature")));
    }
}
