use crate::codec::{apply_single, CodecOp};
use crate::fuzzer::{parse_template, AttackMode, FuzzCase};
use crate::wordlist::WordlistIndex;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{Duration, NaiveDate};
use md5::Md5;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PayloadSource {
    /// Manual list preserving exact strings including empty `""` and whitespace-only `" "`.
    SimpleList { items: Vec<String> },
    /// Lossless arbitrary binary payloads (NULs, invalid UTF-8) encoded as Base64.
    BinaryList { items_base64: Vec<String> },
    /// Inclusive arithmetic range computed lazily in O(1) memory.
    Numbers {
        start: i64,
        end: i64,
        #[serde(default = "default_step")]
        step: i64,
        #[serde(default)]
        zero_pad_width: usize,
        #[serde(default)]
        hex: bool,
    },
    /// Sequential dates starting from `YYYY-MM-DD`.
    Dates {
        start_ymd: String,
        count: u32,
        #[serde(default = "default_u32_one")]
        step_days: u32,
        #[serde(default = "default_date_fmt")]
        format: String,
    },
    /// Emits empty `""` payload `count` times (classic null-payload driver).
    NullPayloads { count: usize },
    /// Increments each byte of `base` by +1 one offset at a time.
    CharacterFrobber { base: String },
    /// Flips every single bit of `base_base64` one bit at a time.
    BitFlipper { base_base64: String },
    /// Deterministic case mutations (lower, UPPER, Title, sWaP, aLtErNaTiNg).
    CaseMutations { base: String },
    /// Lazy O(1)-memory mixed-radix brute-force iterator over `charset` for lengths `min_len..=max_len`.
    BruteForcer {
        charset: String,
        min_len: usize,
        max_len: usize,
    },
    /// Generates common username variants from `"First Last"` or `"first.last"`.
    UsernameGenerator { base: String },
    /// Appends backup/source extensions to `base`.
    ExtensionGenerator {
        base: String,
        #[serde(default = "default_extensions")]
        extensions: Vec<String>,
    },
    /// Reads one payload per line of a local wordlist file, as raw bytes: whitespace is
    /// kept and the file does not have to be UTF-8. The file is scanned once for its line
    /// offsets and then read a line at a time.
    WordlistFile {
        path: String,
        #[serde(skip)]
        index: WordlistIndex,
    },
    /// Response-derived sequential token chain (requires `concurrency == 1`).
    RecursiveGrep {
        initial_value: String,
        extractor_regex: String,
        #[serde(default = "default_usize_one")]
        group: usize,
        #[serde(default = "default_recursive_iters")]
        max_iterations: usize,
    },
}

fn default_step() -> i64 {
    1
}
fn default_u32_one() -> u32 {
    1
}
fn default_usize_one() -> usize {
    1
}
fn default_recursive_iters() -> usize {
    10
}
fn default_date_fmt() -> String {
    "%Y-%m-%d".into()
}
fn default_extensions() -> Vec<String> {
    vec![
        ".bak".into(),
        ".old".into(),
        ".orig".into(),
        ".swp".into(),
        ".zip".into(),
        ".tar.gz".into(),
        "~".into(),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PayloadProcessor {
    Prefix { value: String },
    Suffix { value: String },
    Replace {
        pattern: String,
        replacement: String,
        #[serde(default)]
        is_regex: bool,
    },
    Substring { start: usize, len: usize },
    Encode { op: CodecOp },
    Hash {
        /// `sha256`, `sha1`, or `md5`
        algorithm: String,
    },
    Lowercase,
    Uppercase,
    /// Filter rule: drops payload if regex matches (or if it does NOT match when `invert = true`).
    SkipIfRegex {
        pattern: String,
        #[serde(default)]
        invert: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadSetSpec {
    pub source: PayloadSource,
    #[serde(default)]
    pub processors: Vec<PayloadProcessor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzExtractColumn {
    pub name: String,
    pub pattern: String,
    #[serde(default = "default_usize_one")]
    pub group: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzPreviewCase {
    pub iteration: u64,
    pub payloads_display: Vec<String>,
    pub raw_request_text: String,
    pub raw_request_base64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzWorkloadPreview {
    pub total_cases: String,
    pub requires_sequential: bool,
    pub positions_found: usize,
    pub sample_cases: Vec<FuzzPreviewCase>,
}

/// Apply an ordered chain of `PayloadProcessor` transforms to raw payload bytes.
/// Returns `Ok(None)` if a `SkipIfRegex` filter rejects the payload.
pub fn apply_processor_chain(
    input: Vec<u8>,
    processors: &[PayloadProcessor],
) -> Result<Option<Vec<u8>>, String> {
    let mut cur = input;
    for proc in processors {
        match proc {
            PayloadProcessor::Prefix { value } => {
                let mut next = Vec::with_capacity(value.len() + cur.len());
                next.extend_from_slice(value.as_bytes());
                next.extend_from_slice(&cur);
                cur = next;
            }
            PayloadProcessor::Suffix { value } => {
                cur.extend_from_slice(value.as_bytes());
            }
            PayloadProcessor::Replace {
                pattern,
                replacement,
                is_regex,
            } => {
                let s = String::from_utf8_lossy(&cur).to_string();
                let out = if *is_regex {
                    let re = Regex::new(pattern)
                        .map_err(|e| format!("invalid replace regex '{pattern}': {e}"))?;
                    re.replace_all(&s, replacement.as_str()).into_owned()
                } else {
                    s.replace(pattern.as_str(), replacement.as_str())
                };
                cur = out.into_bytes();
            }
            PayloadProcessor::Substring { start, len } => {
                let begin = (*start).min(cur.len());
                let end = begin.saturating_add(*len).min(cur.len());
                cur = cur[begin..end].to_vec();
            }
            PayloadProcessor::Encode { op } => {
                cur = apply_single(&cur, op).map_err(|e| e.to_string())?;
            }
            PayloadProcessor::Hash { algorithm } => {
                let digest = match algorithm.trim().to_ascii_lowercase().as_str() {
                    "sha256" => {
                        let mut h = Sha256::new();
                        h.update(&cur);
                        hex::encode(h.finalize())
                    }
                    "sha1" => {
                        let mut h = Sha1::new();
                        h.update(&cur);
                        hex::encode(h.finalize())
                    }
                    "md5" => {
                        let mut h = Md5::new();
                        h.update(&cur);
                        hex::encode(h.finalize())
                    }
                    other => {
                        return Err(format!(
                            "unsupported hash algorithm '{other}'; expected sha256, sha1, or md5"
                        ));
                    }
                };
                cur = digest.into_bytes();
            }
            PayloadProcessor::Lowercase => {
                cur = String::from_utf8_lossy(&cur).to_lowercase().into_bytes();
            }
            PayloadProcessor::Uppercase => {
                cur = String::from_utf8_lossy(&cur).to_uppercase().into_bytes();
            }
            PayloadProcessor::SkipIfRegex { pattern, invert } => {
                let re = Regex::new(pattern)
                    .map_err(|e| format!("invalid filter regex '{pattern}': {e}"))?;
                let txt = String::from_utf8_lossy(&cur);
                let matched = re.is_match(&txt);
                let should_skip = if *invert { !matched } else { matched };
                if should_skip {
                    return Ok(None);
                }
            }
        }
    }
    Ok(Some(cur))
}

impl PayloadSource {
    /// A wordlist file source whose line index is built on first use.
    pub fn wordlist_file(path: impl Into<String>) -> Self {
        PayloadSource::WordlistFile { path: path.into(), index: WordlistIndex::default() }
    }

    pub fn is_recursive_grep(&self) -> bool {
        matches!(self, PayloadSource::RecursiveGrep { .. })
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            PayloadSource::BinaryList { items_base64 } => {
                for (i, b) in items_base64.iter().enumerate() {
                    STANDARD
                        .decode(b)
                        .map_err(|e| format!("invalid base64 in BinaryList[{i}]: {e}"))?;
                }
                Ok(())
            }
            PayloadSource::Numbers { step, .. } => {
                if *step == 0 {
                    return Err("Numbers payload source step must not be 0".into());
                }
                Ok(())
            }
            PayloadSource::Dates {
                start_ymd,
                step_days,
                ..
            } => {
                NaiveDate::parse_from_str(start_ymd, "%Y-%m-%d")
                    .map_err(|e| format!("invalid start_ymd '{start_ymd}': {e}"))?;
                if *step_days == 0 {
                    return Err("Dates step_days must be >= 1".into());
                }
                Ok(())
            }
            PayloadSource::BitFlipper { base_base64 } => {
                STANDARD
                    .decode(base_base64)
                    .map_err(|e| format!("invalid base_base64 in BitFlipper: {e}"))?;
                Ok(())
            }
            PayloadSource::BruteForcer {
                charset,
                min_len,
                max_len,
            } => {
                if charset.is_empty() {
                    return Err("BruteForcer charset must not be empty".into());
                }
                if min_len > max_len {
                    return Err("BruteForcer min_len must be <= max_len".into());
                }
                Ok(())
            }
            PayloadSource::WordlistFile { path, .. } => {
                if !std::path::Path::new(path).exists() {
                    return Err(format!("wordlist file '{path}' not found"));
                }
                Ok(())
            }
            PayloadSource::RecursiveGrep {
                extractor_regex,
                max_iterations,
                ..
            } => {
                Regex::new(extractor_regex)
                    .map_err(|e| format!("invalid recursive_grep regex: {e}"))?;
                if *max_iterations == 0 {
                    return Err("recursive_grep max_iterations must be >= 1".into());
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Exact cardinality (`u128`) computed in O(1) memory without materializing large ranges!
    pub fn exact_len(&self) -> Result<u128, String> {
        self.validate()?;
        match self {
            PayloadSource::SimpleList { items } => Ok(items.len() as u128),
            PayloadSource::BinaryList { items_base64 } => Ok(items_base64.len() as u128),
            PayloadSource::Numbers { start, end, step, .. } => {
                if (*step > 0 && start > end) || (*step < 0 && start < end) {
                    return Ok(0);
                }
                let diff = (*end as i128 - *start as i128).unsigned_abs();
                let st = (*step as i128).unsigned_abs();
                Ok(diff / st + 1)
            }
            PayloadSource::Dates { count, .. } => Ok(*count as u128),
            PayloadSource::NullPayloads { count } => Ok(*count as u128),
            PayloadSource::CharacterFrobber { base } => Ok(base.len() as u128),
            PayloadSource::BitFlipper { base_base64 } => {
                let raw = STANDARD.decode(base_base64).map_err(|e| e.to_string())?;
                Ok((raw.len() as u128).saturating_mul(8))
            }
            PayloadSource::CaseMutations { base } => Ok(generate_case_mutations(base).len() as u128),
            PayloadSource::BruteForcer {
                charset,
                min_len,
                max_len,
            } => {
                let base = charset.chars().count() as u128;
                let mut total: u128 = 0;
                for len in *min_len..=*max_len {
                    let pow = checked_pow_sat(base, len as u32);
                    total = total.saturating_add(pow);
                }
                Ok(total)
            }
            PayloadSource::UsernameGenerator { base } => {
                Ok(generate_usernames(base).len() as u128)
            }
            PayloadSource::ExtensionGenerator { extensions, .. } => Ok(extensions.len() as u128),
            PayloadSource::WordlistFile { path, index } => Ok(index.line_count(path)? as u128),
            PayloadSource::RecursiveGrep { max_iterations, .. } => Ok(*max_iterations as u128),
        }
    }

    /// Random-access O(1)-memory synthesis of payload #`idx` (raw bytes).
    pub fn item_at(&self, idx: u128) -> Result<Option<Vec<u8>>, String> {
        let len = self.exact_len()?;
        if idx >= len {
            return Ok(None);
        }
        match self {
            PayloadSource::SimpleList { items } => Ok(items.get(idx as usize).map(|s| s.as_bytes().to_vec())),
            PayloadSource::BinaryList { items_base64 } => {
                let Some(b) = items_base64.get(idx as usize) else {
                    return Ok(None);
                };
                STANDARD
                    .decode(b)
                    .map(Some)
                    .map_err(|e| format!("invalid base64: {e}"))
            }
            PayloadSource::Numbers {
                start,
                step,
                zero_pad_width,
                hex,
                ..
            } => {
                let val = (*start as i128) + (idx as i128) * (*step as i128);
                let formatted = if *hex {
                    if *zero_pad_width > 0 {
                        format!("{val:0width$x}", width = *zero_pad_width)
                    } else {
                        format!("{val:x}")
                    }
                } else if *zero_pad_width > 0 {
                    format!("{val:0width$}", width = *zero_pad_width)
                } else {
                    val.to_string()
                };
                Ok(Some(formatted.into_bytes()))
            }
            PayloadSource::Dates {
                start_ymd,
                step_days,
                format,
                ..
            } => {
                let d0 = NaiveDate::parse_from_str(start_ymd, "%Y-%m-%d")
                    .map_err(|e| e.to_string())?;
                let d = d0 + Duration::days((idx as i64) * (*step_days as i64));
                Ok(Some(d.format(format).to_string().into_bytes()))
            }
            PayloadSource::NullPayloads { .. } => Ok(Some(Vec::new())),
            PayloadSource::CharacterFrobber { base } => {
                let mut bytes = base.as_bytes().to_vec();
                let pos = idx as usize;
                if pos < bytes.len() {
                    bytes[pos] = bytes[pos].wrapping_add(1);
                    Ok(Some(bytes))
                } else {
                    Ok(None)
                }
            }
            PayloadSource::BitFlipper { base_base64 } => {
                let mut bytes = STANDARD.decode(base_base64).map_err(|e| e.to_string())?;
                let bit_idx = idx as usize;
                let byte_pos = bit_idx / 8;
                let bit_pos = bit_idx % 8;
                if byte_pos < bytes.len() {
                    bytes[byte_pos] ^= 1u8 << bit_pos;
                    Ok(Some(bytes))
                } else {
                    Ok(None)
                }
            }
            PayloadSource::CaseMutations { base } => {
                let all = generate_case_mutations(base);
                Ok(all.get(idx as usize).map(|s| s.as_bytes().to_vec()))
            }
            PayloadSource::BruteForcer {
                charset,
                min_len,
                max_len,
            } => {
                let chars: Vec<char> = charset.chars().collect();
                let base = chars.len() as u128;
                let mut rem = idx;
                for len in *min_len..=*max_len {
                    let count_for_len = checked_pow_sat(base, len as u32);
                    if rem < count_for_len {
                        let mut out_chars = vec![chars[0]; len];
                        let mut n = rem;
                        for pos in (0..len).rev() {
                            out_chars[pos] = chars[(n % base) as usize];
                            n /= base;
                        }
                        let s: String = out_chars.into_iter().collect();
                        return Ok(Some(s.into_bytes()));
                    }
                    rem -= count_for_len;
                }
                Ok(None)
            }
            PayloadSource::UsernameGenerator { base } => {
                let all = generate_usernames(base);
                Ok(all.get(idx as usize).map(|s| s.as_bytes().to_vec()))
            }
            PayloadSource::ExtensionGenerator { base, extensions } => {
                Ok(extensions.get(idx as usize).map(|ext| format!("{base}{ext}").into_bytes()))
            }
            PayloadSource::WordlistFile { path, index } => index.line(path, idx as u64),
            PayloadSource::RecursiveGrep { initial_value, .. } => {
                Ok(Some(initial_value.as_bytes().to_vec()))
            }
        }
    }
}

fn checked_pow_sat(base: u128, exp: u32) -> u128 {
    let mut acc: u128 = 1;
    for _ in 0..exp {
        acc = acc.saturating_mul(base);
    }
    acc
}

fn generate_case_mutations(base: &str) -> Vec<String> {
    let mut out = Vec::new();
    let push_uniq = |list: &mut Vec<String>, s: String| {
        if !list.contains(&s) {
            list.push(s);
        }
    };
    push_uniq(&mut out, base.to_lowercase());
    push_uniq(&mut out, base.to_uppercase());
    let mut chars = base.chars();
    if let Some(first) = chars.next() {
        let title = format!("{}{}", first.to_uppercase(), chars.as_str().to_lowercase());
        push_uniq(&mut out, title);
    }
    let swapped: String = base
        .chars()
        .map(|c| {
            if c.is_uppercase() {
                c.to_lowercase().to_string()
            } else {
                c.to_uppercase().to_string()
            }
        })
        .collect();
    push_uniq(&mut out, swapped);
    let alt: String = base
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_uppercase().to_string()
            } else {
                c.to_lowercase().to_string()
            }
        })
        .collect();
    push_uniq(&mut out, alt);
    out
}

fn generate_usernames(base: &str) -> Vec<String> {
    let tokens: Vec<String> = base
        .split(|c: char| c.is_whitespace() || c == '.' || c == '_' || c == '-')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut out = Vec::new();
    let push_uniq = |list: &mut Vec<String>, s: String| {
        if !s.is_empty() && !list.contains(&s) {
            list.push(s);
        }
    };
    if tokens.is_empty() {
        return out;
    }
    if tokens.len() == 1 {
        push_uniq(&mut out, tokens[0].clone());
        return out;
    }
    let first = &tokens[0];
    let last = &tokens[tokens.len() - 1];
    let f1 = first.chars().next().unwrap_or(' ');
    let l1 = last.chars().next().unwrap_or(' ');
    push_uniq(&mut out, format!("{first}.{last}"));
    push_uniq(&mut out, format!("{first}_{last}"));
    push_uniq(&mut out, format!("{first}-{last}"));
    push_uniq(&mut out, format!("{first}{last}"));
    push_uniq(&mut out, format!("{f1}{last}"));
    push_uniq(&mut out, format!("{f1}.{last}"));
    push_uniq(&mut out, format!("{first}{l1}"));
    push_uniq(&mut out, format!("{last}.{first}"));
    push_uniq(&mut out, first.clone());
    push_uniq(&mut out, last.clone());
    out
}

/// Validate `PayloadSetSpec` list against attack mode and concurrency rules.
/// Explicitly rejects `RecursiveGrep` with `concurrency > 1` (PAR-09 criterion 2).
pub fn validate_payload_specs(
    specs: &[PayloadSetSpec],
    concurrency: u32,
) -> Result<bool, String> {
    let mut has_recursive = false;
    for (idx, s) in specs.iter().enumerate() {
        s.source
            .validate()
            .map_err(|e| format!("payload set {idx}: {e}"))?;
        if s.source.is_recursive_grep() {
            has_recursive = true;
        }
        // Dry-validate processor regexes/hashes on empty input
        let _ = apply_processor_chain(Vec::new(), &s.processors)
            .map_err(|e| format!("payload set {idx} processor error: {e}"))?;
    }
    if has_recursive && concurrency > 1 {
        return Err(
            "recursive_grep payload source requires sequential execution (concurrency must be 1)"
                .into(),
        );
    }
    Ok(has_recursive)
}

/// Compute exact saturating workload cardinality (`u128`) over `PayloadSetSpec`s in O(positions) memory!
pub fn estimate_specs_cardinality(
    template_raw: &[u8],
    mode: AttackMode,
    specs: &[PayloadSetSpec],
) -> Result<(u128, usize), String> {
    let parts = parse_template(template_raw);
    let positions = parts.originals.len();
    if positions == 0 || specs.is_empty() {
        return Ok((0, positions));
    }
    let mut lens = Vec::with_capacity(specs.len());
    for s in specs {
        lens.push(s.source.exact_len()?);
    }
    let total = match mode {
        AttackMode::Sniper => (positions as u128).saturating_mul(lens[0]),
        AttackMode::BatteringRam => lens[0],
        AttackMode::Pitchfork => (0..positions)
            .map(|i| lens.get(i).copied().unwrap_or(0))
            .min()
            .unwrap_or(0),
        AttackMode::ClusterBomb => {
            let mut prod: u128 = 1;
            for i in 0..positions {
                let l = lens.get(i).copied().unwrap_or(0);
                if l == 0 {
                    return Ok((0, positions));
                }
                prod = prod.saturating_mul(l);
            }
            prod
        }
    };
    Ok((total, positions))
}

/// Synthesize a single lazy `FuzzCase` at index `idx` directly from `PayloadSetSpec`s + processors.
/// Returns `Ok(None)` if index is out of range OR filtered out by a `SkipIfRegex` processor.
pub fn synthesize_spec_case_at(
    template_raw: &[u8],
    mode: AttackMode,
    specs: &[PayloadSetSpec],
    idx: u128,
    recursive_override: Option<&[u8]>,
) -> Result<Option<FuzzCase>, String> {
    let parts = parse_template(template_raw);
    let positions = parts.originals.len();
    let (total, _) = estimate_specs_cardinality(template_raw, mode, specs)?;
    if idx >= total || positions == 0 || specs.is_empty() {
        return Ok(None);
    }

    let get_proc_bytes = |set_idx: usize, item_idx: u128| -> Result<Option<Vec<u8>>, String> {
        let spec = &specs[set_idx];
        let raw = if spec.source.is_recursive_grep() {
            if let Some(ov) = recursive_override {
                ov.to_vec()
            } else {
                match spec.source.item_at(item_idx)? {
                    Some(b) => b,
                    None => return Ok(None),
                }
            }
        } else {
            match spec.source.item_at(item_idx)? {
                Some(b) => b,
                None => return Ok(None),
            }
        };
        apply_processor_chain(raw, &spec.processors)
    };

    let iteration = usize::try_from(idx).unwrap_or(usize::MAX);
    match mode {
        AttackMode::Sniper => {
            let l0 = specs[0].source.exact_len()?;
            if l0 == 0 {
                return Ok(None);
            }
            let pos_idx = (idx / l0) as usize;
            let item_idx = idx % l0;
            let Some(val) = get_proc_bytes(0, item_idx)? else {
                return Ok(None);
            };
            let mut reps = parts.originals.clone();
            reps[pos_idx] = val.clone();
            Ok(Some(FuzzCase {
                iteration,
                payloads: vec![String::from_utf8_lossy(&val).to_string()],
                raw_request: parts.render(&reps),
            }))
        }
        AttackMode::BatteringRam => {
            let Some(val) = get_proc_bytes(0, idx)? else {
                return Ok(None);
            };
            let reps = vec![val.clone(); positions];
            Ok(Some(FuzzCase {
                iteration,
                payloads: vec![String::from_utf8_lossy(&val).to_string()],
                raw_request: parts.render(&reps),
            }))
        }
        AttackMode::Pitchfork => {
            let mut reps = Vec::with_capacity(positions);
            let mut disp = Vec::with_capacity(positions);
            for pos_idx in 0..positions {
                let Some(val) = get_proc_bytes(pos_idx, idx)? else {
                    return Ok(None);
                };
                disp.push(String::from_utf8_lossy(&val).to_string());
                reps.push(val);
            }
            Ok(Some(FuzzCase {
                iteration,
                payloads: disp,
                raw_request: parts.render(&reps),
            }))
        }
        AttackMode::ClusterBomb => {
            let mut rem = idx;
            let mut indices = vec![0u128; positions];
            for pos_idx in (0..positions).rev() {
                let base = specs[pos_idx].source.exact_len()?;
                if base == 0 {
                    return Ok(None);
                }
                indices[pos_idx] = rem % base;
                rem /= base;
            }
            let mut reps = Vec::with_capacity(positions);
            let mut disp = Vec::with_capacity(positions);
            for pos_idx in 0..positions {
                let Some(val) = get_proc_bytes(pos_idx, indices[pos_idx])? else {
                    return Ok(None);
                };
                disp.push(String::from_utf8_lossy(&val).to_string());
                reps.push(val);
            }
            Ok(Some(FuzzCase {
                iteration,
                payloads: disp,
                raw_request: parts.render(&reps),
            }))
        }
    }
}

pub fn preview_workload(
    template_raw: &[u8],
    mode: AttackMode,
    specs: &[PayloadSetSpec],
    concurrency: u32,
    sample_limit: usize,
) -> Result<FuzzWorkloadPreview, String> {
    let requires_sequential = validate_payload_specs(specs, concurrency)?;
    let (total, positions_found) = estimate_specs_cardinality(template_raw, mode, specs)?;
    let mut sample_cases = Vec::new();
    let max_scan = (sample_limit.clamp(1, 50) as u128).saturating_mul(4).min(total);
    for idx in 0..max_scan {
        if sample_cases.len() >= sample_limit.clamp(1, 50) {
            break;
        }
        if let Some(case) = synthesize_spec_case_at(template_raw, mode, specs, idx, None)? {
            sample_cases.push(FuzzPreviewCase {
                iteration: idx as u64,
                payloads_display: case.payloads,
                raw_request_text: String::from_utf8_lossy(&case.raw_request).to_string(),
                raw_request_base64: STANDARD.encode(&case.raw_request),
            });
        }
    }
    Ok(FuzzWorkloadPreview {
        total_cases: total.to_string(),
        requires_sequential,
        positions_found,
        sample_cases,
    })
}

/// Extract custom regex column values from a raw response for PAR-09 Fuzz analysis.
pub fn extract_fuzz_columns(
    resp_text: &str,
    columns: &[FuzzExtractColumn],
) -> Vec<(String, Option<String>)> {
    columns
        .iter()
        .map(|col| {
            let val = Regex::new(&col.pattern).ok().and_then(|re| {
                re.captures(resp_text)
                    .and_then(|caps| caps.get(col.group).or_else(|| caps.get(0)))
                    .map(|m| m.as_str().to_string())
            });
            (col.name.clone(), val)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_payload_generators_processors_binary_whitespace_and_cardinality() {
        // 1. SimpleList preserves empty and whitespace-only payloads
        let simple = PayloadSource::SimpleList {
            items: vec!["".into(), " ".into(), "  \t ".into(), "admin".into()],
        };
        assert_eq!(simple.exact_len().unwrap(), 4);
        assert_eq!(simple.item_at(0).unwrap().unwrap(), b"");
        assert_eq!(simple.item_at(1).unwrap().unwrap(), b" ");
        assert_eq!(simple.item_at(2).unwrap().unwrap(), b"  \t ");

        // 2. BinaryList preserves raw NUL + invalid UTF-8 bytes verbatim
        let bin_bytes = vec![0x00, 0xff, 0xfe, b'A'];
        let bin = PayloadSource::BinaryList {
            items_base64: vec![STANDARD.encode(&bin_bytes)],
        };
        assert_eq!(bin.item_at(0).unwrap().unwrap(), bin_bytes);

        // 3. Numbers (decimal + hex + padding), Dates, NullPayloads, CharacterFrobber, BitFlipper
        let nums = PayloadSource::Numbers {
            start: 10,
            end: 20,
            step: 5,
            zero_pad_width: 4,
            hex: false,
        };
        assert_eq!(nums.exact_len().unwrap(), 3);
        assert_eq!(nums.item_at(0).unwrap().unwrap(), b"0010");
        assert_eq!(nums.item_at(2).unwrap().unwrap(), b"0020");

        let dates = PayloadSource::Dates {
            start_ymd: "2026-01-30".into(),
            count: 3,
            step_days: 1,
            format: "%Y-%m-%d".into(),
        };
        assert_eq!(dates.item_at(2).unwrap().unwrap(), b"2026-02-01");

        let nulls = PayloadSource::NullPayloads { count: 5 };
        assert_eq!(nulls.exact_len().unwrap(), 5);
        assert_eq!(nulls.item_at(4).unwrap().unwrap(), b"");

        let frob = PayloadSource::CharacterFrobber { base: "abc".into() };
        assert_eq!(frob.item_at(0).unwrap().unwrap(), b"bbc");
        assert_eq!(frob.item_at(2).unwrap().unwrap(), b"abd");

        let flip = PayloadSource::BitFlipper {
            base_base64: STANDARD.encode(b"A"),
        };
        assert_eq!(flip.exact_len().unwrap(), 8);
        assert_eq!(flip.item_at(0).unwrap().unwrap(), vec![b'A' ^ 1]);

        // 4. Huge BruteForcer computes exact cardinality and seeks in O(1) memory!
        let bf = PayloadSource::BruteForcer {
            charset: "0123456789".into(),
            min_len: 1,
            max_len: 6,
        };
        assert_eq!(bf.exact_len().unwrap(), 1_111_110);
        assert_eq!(bf.item_at(0).unwrap().unwrap(), b"0");
        assert_eq!(bf.item_at(10).unwrap().unwrap(), b"00");
        assert_eq!(bf.item_at(1_111_109).unwrap().unwrap(), b"999999");

        // 5. Username & Extension generators + Case mutations
        let users = PayloadSource::UsernameGenerator {
            base: "Dean Pierce".into(),
        };
        let u0 = String::from_utf8(users.item_at(0).unwrap().unwrap()).unwrap();
        assert_eq!(u0, "dean.pierce");
        assert!(users.exact_len().unwrap() >= 8);

        let exts = PayloadSource::ExtensionGenerator {
            base: "config.php".into(),
            extensions: vec![".bak".into(), ".old".into()],
        };
        assert_eq!(exts.item_at(0).unwrap().unwrap(), b"config.php.bak");

        // 6. Processor transform ordering matters: Prefix -> Base64 != Base64 -> Prefix
        let p1 = vec![
            PayloadProcessor::Prefix { value: "user:".into() },
            PayloadProcessor::Encode { op: CodecOp::Base64Encode },
        ];
        let p2 = vec![
            PayloadProcessor::Encode { op: CodecOp::Base64Encode },
            PayloadProcessor::Prefix { value: "user:".into() },
        ];
        let o1 = apply_processor_chain(b"bob".to_vec(), &p1).unwrap().unwrap();
        let o2 = apply_processor_chain(b"bob".to_vec(), &p2).unwrap().unwrap();
        assert_eq!(o1, b"dXNlcjpib2I=");
        assert_eq!(o2, b"user:Ym9i");
        assert_ne!(o1, o2);

        // SkipIfRegex filter processor
        let filt = vec![PayloadProcessor::SkipIfRegex {
            pattern: "^skip".into(),
            invert: false,
        }];
        assert!(apply_processor_chain(b"skip_me".to_vec(), &filt).unwrap().is_none());
        assert_eq!(
            apply_processor_chain(b"keep_me".to_vec(), &filt).unwrap().unwrap(),
            b"keep_me"
        );

        // 7. RecursiveGrep rejects concurrency > 1 and accepts concurrency == 1
        let rec_spec = vec![PayloadSetSpec {
            source: PayloadSource::RecursiveGrep {
                initial_value: "seed-0".into(),
                extractor_regex: r"next=([a-z0-9-]+)".into(),
                group: 1,
                max_iterations: 4,
            },
            processors: Vec::new(),
        }];
        assert!(validate_payload_specs(&rec_spec, 2).is_err());
        assert_eq!(validate_payload_specs(&rec_spec, 1).unwrap(), true);
    }

    fn wordlist_specs(list: &crate::wordlist::TempWordlist) -> Vec<PayloadSetSpec> {
        vec![PayloadSetSpec { source: PayloadSource::wordlist_file(list.path()), processors: Vec::new() }]
    }

    #[test]
    fn wordlist_file_payloads_are_the_exact_bytes_of_each_line() {
        let list = crate::wordlist::TempWordlist::new(b"admin\r\n\xff\xfe\n\n  two words \nlast");
        let specs = wordlist_specs(&list);
        let source = &specs[0].source;
        assert_eq!(source.exact_len().unwrap(), 5);
        let items: Vec<Vec<u8>> = (0..5).map(|idx| source.item_at(idx).unwrap().unwrap()).collect();
        assert_eq!(items, [&b"admin"[..], b"\xff\xfe", b"", b"  two words ", b"last"]);
        assert_eq!(source.item_at(5).unwrap(), None);

        // Requests carry the bytes of the line. Only the displayed payload is lossy text.
        let template = "POST /login HTTP/1.1\r\nHost: fixture.invalid\r\n\r\nuser=\u{a7}a\u{a7}&pass=\u{a7}b\u{a7}".as_bytes();
        assert_eq!(estimate_specs_cardinality(template, AttackMode::Sniper, &specs).unwrap(), (10, 2));
        let case = synthesize_spec_case_at(template, AttackMode::Sniper, &specs, 6, None).unwrap().unwrap();
        assert!(case.raw_request.ends_with(b"\r\n\r\nuser=a&pass=\xff\xfe"), "{:?}", case.raw_request);
        assert_eq!(case.payloads, ["\u{fffd}\u{fffd}"]);
        let case = synthesize_spec_case_at(template, AttackMode::BatteringRam, &specs, 3, None).unwrap().unwrap();
        assert!(case.raw_request.ends_with(b"user=  two words &pass=  two words "));
        assert_eq!(synthesize_spec_case_at(template, AttackMode::Sniper, &specs, 10, None).unwrap().map(|case| case.iteration), None);

        // Processors receive the same bytes.
        let encoded = vec![PayloadSetSpec {
            source: specs[0].source.clone(),
            processors: vec![PayloadProcessor::Hash { algorithm: "md5".into() }],
        }];
        let case = synthesize_spec_case_at(template, AttackMode::BatteringRam, &encoded, 1, None).unwrap().unwrap();
        assert_eq!(case.payloads, ["f3b25701fe362ec84616a93a45ce9998"]);

        // The stored form is unchanged: the line index is not part of it.
        let json = serde_json::to_value(source).unwrap();
        assert_eq!(json, serde_json::json!({"kind": "wordlist_file", "path": list.path()}));
        let reopened: PayloadSource = serde_json::from_value(json).unwrap();
        assert_eq!(reopened.item_at(1).unwrap().unwrap(), b"\xff\xfe");

        let missing = vec![PayloadSetSpec {
            source: PayloadSource::wordlist_file(format!("{}.missing", list.path())),
            processors: Vec::new(),
        }];
        assert!(validate_payload_specs(&missing, 1).unwrap_err().contains("words.txt.missing"));
    }

    /// What each case cost before the line index: the whole file read and split four
    /// times, three for the line count and one for the line.
    fn reread_whole_file(path: &str, idx: usize) -> Vec<u8> {
        for _ in 0..3 {
            std::hint::black_box(std::fs::read_to_string(path).unwrap().lines().count());
        }
        std::fs::read_to_string(path).unwrap().lines().nth(idx).unwrap().as_bytes().to_vec()
    }

    #[test]
    #[ignore = "measurement: run with --release -- --ignored --nocapture"]
    fn profile_wordlist_case_synthesis() {
        let template = "GET /login?user=\u{a7}x\u{a7} HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n".as_bytes();
        for lines in [2_000usize, 20_000, 200_000, 2_000_000] {
            let words: String = (0..lines).map(|n| format!("candidate-{n:07}\n")).collect();
            let list = crate::wordlist::TempWordlist::new(words.as_bytes());
            let specs = wordlist_specs(&list);
            let started = std::time::Instant::now();
            let mut request_bytes = 0usize;
            for idx in 0..lines as u128 {
                let case = synthesize_spec_case_at(template, AttackMode::Sniper, &specs, idx, None).unwrap().unwrap();
                request_bytes += case.raw_request.len();
            }
            let indexed = started.elapsed().as_secs_f64();
            // The quadratic reference is only practical for the two small lists.
            let reread = (lines <= 20_000).then(|| {
                let (path, started) = (list.path(), std::time::Instant::now());
                for idx in 0..lines {
                    std::hint::black_box(reread_whole_file(&path, idx));
                }
                started.elapsed().as_secs_f64()
            });
            println!(
                "{{\"lines\":{lines},\"wordlist_bytes\":{},\"request_bytes\":{request_bytes},\"indexed_ms\":{:.2},\"indexed_us_per_case\":{:.2},\"reread_ms\":{}}}",
                words.len(), indexed * 1e3, indexed * 1e6 / lines as f64,
                reread.map_or("null".to_string(), |seconds| format!("{:.2}", seconds * 1e3)),
            );
        }
    }
}
