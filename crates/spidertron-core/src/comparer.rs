use crate::http::{find_header_end, split_raw_lines, DEFAULT_MAX_DECODED_BYTES};
use crate::inspector::inspect_http_message;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const DEFAULT_VOLATILE_HEADERS: &[&str] = &[
    "date",
    "etag",
    "expires",
    "age",
    "last-modified",
    "x-request-id",
    "x-correlation-id",
    "x-trace-id",
    "x-amzn-requestid",
    "cf-ray",
    "set-cookie",
    "cookie",
    "authorization",
    "x-csrf-token",
    "x-xsrf-token",
];

const MAX_MYERS_EDIT_DISTANCE: usize = 1500;
const MAX_DIFF_UNITS: usize = 131_072;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiffMode {
    #[default]
    Line,
    Word,
    Byte,
    Structured,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MaskConfig {
    #[serde(default)]
    pub mask_volatile_headers: bool,
    #[serde(default)]
    pub mask_headers: Vec<String>,
    #[serde(default)]
    pub mask_regexes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    Equal,
    Delete,
    Insert,
    Replace,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffHunk {
    pub index: usize,
    pub kind: DiffKind,
    pub left_text: String,
    pub right_text: String,
    pub left_hex: Option<String>,
    pub right_hex: Option<String>,
    pub left_start: usize,
    pub left_count: usize,
    pub right_start: usize,
    pub right_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuredDiffRow {
    pub section: String,
    pub name: String,
    pub kind: DiffKind,
    pub left_value: Option<String>,
    pub right_value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffStats {
    pub equal_units: usize,
    pub deleted_units: usize,
    pub inserted_units: usize,
    pub changed_hunks: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompareResult {
    pub mode: DiffMode,
    pub left_byte_len: usize,
    pub right_byte_len: usize,
    pub left_sha256: String,
    pub right_sha256: String,
    pub identical: bool,
    pub identical_after_masking: bool,
    pub masks_applied: Vec<String>,
    pub mask_warnings: Vec<String>,
    pub truncated: bool,
    pub stats: DiffStats,
    pub hunks: Vec<DiffHunk>,
    pub structured: Vec<StructuredDiffRow>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn apply_masks(input: &[u8], cfg: &MaskConfig) -> (Vec<u8>, Vec<String>, Vec<String>) {
    let mut masked_headers_set: BTreeSet<String> = cfg
        .mask_headers
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    if cfg.mask_volatile_headers {
        for &h in DEFAULT_VOLATILE_HEADERS {
            masked_headers_set.insert(h.to_string());
        }
    }

    let mut applied = Vec::new();
    let mut warnings = Vec::new();
    let mut out = input.to_vec();

    if !masked_headers_set.is_empty() {
        if let Some((hdr_end, body_offset, _)) = find_header_end(&out) {
            let lines = split_raw_lines(&out[..hdr_end]);
            let mut rebuilt = Vec::with_capacity(out.len());
            for (idx, &(line, eol)) in lines.iter().enumerate() {
                if idx > 0 {
                    if let Some(colon) = line.iter().position(|&b| b == b':') {
                        let name_lower =
                            String::from_utf8_lossy(&line[..colon]).trim().to_ascii_lowercase();
                        if masked_headers_set.contains(&name_lower) {
                            rebuilt.extend_from_slice(&line[..=colon]);
                            rebuilt.extend_from_slice(b" <MASKED>");
                            rebuilt.extend_from_slice(eol);
                            let label = format!("header:{name_lower}");
                            if !applied.contains(&label) {
                                applied.push(label);
                            }
                            continue;
                        }
                    }
                }
                rebuilt.extend_from_slice(line);
                rebuilt.extend_from_slice(eol);
            }
            rebuilt.extend_from_slice(&out[hdr_end..body_offset]);
            rebuilt.extend_from_slice(&out[body_offset..]);
            out = rebuilt;
        }
    }

    for pat in &cfg.mask_regexes {
        if pat.is_empty() {
            continue;
        }
        match Regex::new(pat) {
            Ok(re) => {
                if re.is_match(&out) {
                    out = re.replace_all(&out, &b"<MASKED>"[..]).into_owned();
                    applied.push(format!("regex:{pat}"));
                }
            }
            Err(err) => {
                warnings.push(format!("invalid mask regex '{pat}': {err}"));
            }
        }
    }

    (out, applied, warnings)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RawEdit {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

/// Insertion/deletion-aware Myers shortest-edit-script diff with prefix/suffix trimming
/// and bounded worst-case edit distance.
fn myers_diff<T: Eq>(a: &[T], b: &[T], max_d: usize) -> (Vec<RawEdit>, bool) {
    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix + prefix < a.len()
        && suffix + prefix < b.len()
        && a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let a_mid = &a[prefix..a.len() - suffix];
    let b_mid = &b[prefix..b.len() - suffix];

    let mut edits = Vec::with_capacity(a.len() + b.len());
    for i in 0..prefix {
        edits.push(RawEdit::Equal(i, i));
    }

    let mut truncated = false;
    if a_mid.is_empty() {
        for j in 0..b_mid.len() {
            edits.push(RawEdit::Insert(prefix + j));
        }
    } else if b_mid.is_empty() {
        for i in 0..a_mid.len() {
            edits.push(RawEdit::Delete(prefix + i));
        }
    } else {
        let (mid_edits, mid_trunc) = myers_core(a_mid, b_mid, max_d);
        truncated = mid_trunc;
        for op in mid_edits {
            match op {
                RawEdit::Equal(i, j) => edits.push(RawEdit::Equal(prefix + i, prefix + j)),
                RawEdit::Delete(i) => edits.push(RawEdit::Delete(prefix + i)),
                RawEdit::Insert(j) => edits.push(RawEdit::Insert(prefix + j)),
            }
        }
    }

    let a_suf_start = a.len() - suffix;
    let b_suf_start = b.len() - suffix;
    for k in 0..suffix {
        edits.push(RawEdit::Equal(a_suf_start + k, b_suf_start + k));
    }

    (edits, truncated)
}

fn myers_core<T: Eq>(a: &[T], b: &[T], max_d_limit: usize) -> (Vec<RawEdit>, bool) {
    let n = a.len() as isize;
    let m = b.len() as isize;
    let max_d = ((n + m) as usize).min(max_d_limit);
    let offset = max_d as isize;
    let mut v = vec![0isize; 2 * max_d + 1];
    let mut trace: Vec<Vec<i32>> = Vec::new();
    let mut found_d: Option<usize> = None;

    for d in 0..=max_d {
        let di = d as isize;
        // Snapshot active slice v[offset - d ..= offset + d] before updating for step d.
        let mut snap = Vec::with_capacity(2 * d + 1);
        for k in -di..=di {
            snap.push(v[(k + offset) as usize] as i32);
        }
        trace.push(snap);

        let mut k = -di;
        while k <= di {
            let mut x = if k == -di
                || (k != di && v[(k - 1 + offset) as usize] < v[(k + 1 + offset) as usize])
            {
                v[(k + 1 + offset) as usize]
            } else {
                v[(k - 1 + offset) as usize] + 1
            };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[(k + offset) as usize] = x;
            if x >= n && y >= m {
                found_d = Some(d);
                break;
            }
            k += 2;
        }
        if found_d.is_some() {
            break;
        }
    }

    let Some(final_d) = found_d else {
        // Exceeded edit distance bound: emit clean fallback delete+insert for the middle range.
        let mut fallback = Vec::with_capacity(a.len() + b.len());
        for i in 0..a.len() {
            fallback.push(RawEdit::Delete(i));
        }
        for j in 0..b.len() {
            fallback.push(RawEdit::Insert(j));
        }
        return (fallback, true);
    };

    // Backtrack through `trace` from `final_d` down to 0.
    let mut rev_edits = Vec::new();
    let mut x = n;
    let mut y = m;

    for d in (1..=final_d).rev() {
        let di = d as isize;
        let prev_snap = &trace[d];
        let k = x - y;
        let get_prev = |kk: isize| -> isize { prev_snap[(kk + di) as usize] as isize };
        let prev_k = if k == -di || (k != di && get_prev(k - 1) < get_prev(k + 1)) {
            k + 1
        } else {
            k - 1
        };
        let prev_x = get_prev(prev_k);
        let prev_y = prev_x - prev_k;

        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            rev_edits.push(RawEdit::Equal(x as usize, y as usize));
        }
        if x == prev_x {
            y -= 1;
            rev_edits.push(RawEdit::Insert(y as usize));
        } else {
            x -= 1;
            rev_edits.push(RawEdit::Delete(x as usize));
        }
    }
    while x > 0 && y > 0 {
        x -= 1;
        y -= 1;
        rev_edits.push(RawEdit::Equal(x as usize, y as usize));
    }

    rev_edits.reverse();
    (rev_edits, false)
}

fn split_lines_lossless(bytes: &[u8]) -> Vec<Vec<u8>> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            lines.push(bytes[start..=i].to_vec());
            start = i + 1;
        }
    }
    if start < bytes.len() {
        lines.push(bytes[start..].to_vec());
    }
    lines
}

fn tokenize_words(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(bytes[start..i].to_vec());
        } else if b == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            tokens.push(b"\r\n".to_vec());
            i += 2;
        } else if matches!(b, b' ' | b'\t') {
            let start = i;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            tokens.push(bytes[start..i].to_vec());
        } else {
            tokens.push(vec![b]);
            i += 1;
        }
    }
    tokens
}

fn bytes_to_hex_spaced(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn build_hunks_from_tokens(
    a_tokens: &[Vec<u8>],
    b_tokens: &[Vec<u8>],
    edits: &[RawEdit],
    include_hex: bool,
) -> (Vec<DiffHunk>, DiffStats) {
    let mut hunks = Vec::new();
    let mut stats = DiffStats {
        equal_units: 0,
        deleted_units: 0,
        inserted_units: 0,
        changed_hunks: 0,
    };

    let mut idx = 0usize;
    while idx < edits.len() {
        match edits[idx] {
            RawEdit::Equal(li, ri) => {
                let start_l = li;
                let start_r = ri;
                let mut left_buf = Vec::new();
                let mut right_buf = Vec::new();
                let mut count = 0usize;
                while idx < edits.len() {
                    if let RawEdit::Equal(l2, r2) = edits[idx] {
                        left_buf.extend_from_slice(&a_tokens[l2]);
                        right_buf.extend_from_slice(&b_tokens[r2]);
                        count += 1;
                        idx += 1;
                    } else {
                        break;
                    }
                }
                stats.equal_units += count;
                hunks.push(DiffHunk {
                    index: hunks.len(),
                    kind: DiffKind::Equal,
                    left_text: String::from_utf8_lossy(&left_buf).to_string(),
                    right_text: String::from_utf8_lossy(&right_buf).to_string(),
                    left_hex: if include_hex {
                        Some(bytes_to_hex_spaced(&left_buf))
                    } else {
                        None
                    },
                    right_hex: if include_hex {
                        Some(bytes_to_hex_spaced(&right_buf))
                    } else {
                        None
                    },
                    left_start: start_l,
                    left_count: count,
                    right_start: start_r,
                    right_count: count,
                });
            }
            RawEdit::Delete(_) | RawEdit::Insert(_) => {
                let mut left_buf = Vec::new();
                let mut right_buf = Vec::new();
                let mut del_start = None;
                let mut ins_start = None;
                let mut del_count = 0usize;
                let mut ins_count = 0usize;
                while idx < edits.len() {
                    match edits[idx] {
                        RawEdit::Delete(l2) => {
                            if del_start.is_none() {
                                del_start = Some(l2);
                            }
                            left_buf.extend_from_slice(&a_tokens[l2]);
                            del_count += 1;
                            idx += 1;
                        }
                        RawEdit::Insert(r2) => {
                            if ins_start.is_none() {
                                ins_start = Some(r2);
                            }
                            right_buf.extend_from_slice(&b_tokens[r2]);
                            ins_count += 1;
                            idx += 1;
                        }
                        RawEdit::Equal(_, _) => break,
                    }
                }
                stats.deleted_units += del_count;
                stats.inserted_units += ins_count;
                stats.changed_hunks += 1;
                let kind = match (del_count > 0, ins_count > 0) {
                    (true, true) => DiffKind::Replace,
                    (true, false) => DiffKind::Delete,
                    (false, true) => DiffKind::Insert,
                    (false, false) => DiffKind::Equal,
                };
                hunks.push(DiffHunk {
                    index: hunks.len(),
                    kind,
                    left_text: String::from_utf8_lossy(&left_buf).to_string(),
                    right_text: String::from_utf8_lossy(&right_buf).to_string(),
                    left_hex: if include_hex {
                        Some(bytes_to_hex_spaced(&left_buf))
                    } else {
                        None
                    },
                    right_hex: if include_hex {
                        Some(bytes_to_hex_spaced(&right_buf))
                    } else {
                        None
                    },
                    left_start: del_start.unwrap_or(0),
                    left_count: del_count,
                    right_start: ins_start.unwrap_or(0),
                    right_count: ins_count,
                });
            }
        }
    }

    (hunks, stats)
}

fn build_structured_diff(left: &[u8], right: &[u8]) -> (Vec<StructuredDiffRow>, DiffStats) {
    let li = inspect_http_message(left, DEFAULT_MAX_DECODED_BYTES);
    let ri = inspect_http_message(right, DEFAULT_MAX_DECODED_BYTES);

    let mut rows = Vec::new();
    let mut push_pair = |section: &str, name: String, lv: Option<String>, rv: Option<String>| {
        let kind = match (&lv, &rv) {
            (Some(a), Some(b)) if a == b => DiffKind::Equal,
            (Some(_), Some(_)) => DiffKind::Replace,
            (Some(_), None) => DiffKind::Delete,
            (None, Some(_)) => DiffKind::Insert,
            (None, None) => DiffKind::Equal,
        };
        rows.push(StructuredDiffRow {
            section: section.to_string(),
            name,
            kind,
            left_value: lv,
            right_value: rv,
        });
    };

    // Start lines
    let left_first = split_raw_lines(left)
        .first()
        .map(|(l, _)| String::from_utf8_lossy(l).to_string());
    let right_first = split_raw_lines(right)
        .first()
        .map(|(l, _)| String::from_utf8_lossy(l).to_string());
    push_pair("start_line", "start_line".to_string(), left_first, right_first);

    // Compare each structured field section by indexed key (handles duplicate headers cleanly)
    let compare_fields = |section: &str,
                          lf: &[crate::inspector::InspectedField],
                          rf: &[crate::inspector::InspectedField],
                          rows: &mut Vec<StructuredDiffRow>| {
        let mut l_map: std::collections::BTreeMap<(String, usize), String> =
            std::collections::BTreeMap::new();
        let mut l_counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for f in lf {
            let c = l_counts.entry(f.name.clone()).or_insert(0);
            l_map.insert((f.name.clone(), *c), f.decoded_value.clone());
            *c += 1;
        }
        let mut r_map: std::collections::BTreeMap<(String, usize), String> =
            std::collections::BTreeMap::new();
        let mut r_counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for f in rf {
            let c = r_counts.entry(f.name.clone()).or_insert(0);
            r_map.insert((f.name.clone(), *c), f.decoded_value.clone());
            *c += 1;
        }
        let mut all_keys: BTreeSet<(String, usize)> = BTreeSet::new();
        all_keys.extend(l_map.keys().cloned());
        all_keys.extend(r_map.keys().cloned());

        for key in all_keys {
            let lv = l_map.get(&key).cloned();
            let rv = r_map.get(&key).cloned();
            let display = if key.1 == 0 {
                key.0.clone()
            } else {
                format!("{}[{}]", key.0, key.1)
            };
            let kind = match (&lv, &rv) {
                (Some(a), Some(b)) if a == b => DiffKind::Equal,
                (Some(_), Some(_)) => DiffKind::Replace,
                (Some(_), None) => DiffKind::Delete,
                (None, Some(_)) => DiffKind::Insert,
                (None, None) => DiffKind::Equal,
            };
            rows.push(StructuredDiffRow {
                section: section.to_string(),
                name: display,
                kind,
                left_value: lv,
                right_value: rv,
            });
        }
    };

    compare_fields("header", &li.headers, &ri.headers, &mut rows);
    compare_fields("query", &li.query_params, &ri.query_params, &mut rows);
    compare_fields("cookie", &li.cookies, &ri.cookies, &mut rows);
    compare_fields("form", &li.form_params, &ri.form_params, &mut rows);
    compare_fields("json", &li.json_fields, &ri.json_fields, &mut rows);
    compare_fields("xml", &li.xml_fields, &ri.xml_fields, &mut rows);
    compare_fields("multipart", &li.multipart_parts, &ri.multipart_parts, &mut rows);

    if li.decoded_body_byte_len > 0 || ri.decoded_body_byte_len > 0 {
        let lv = Some(li.decoded_body_text);
        let rv = Some(ri.decoded_body_text);
        let kind = if lv == rv {
            DiffKind::Equal
        } else {
            DiffKind::Replace
        };
        rows.push(StructuredDiffRow {
            section: "body".to_string(),
            name: "decoded_body".to_string(),
            kind,
            left_value: lv,
            right_value: rv,
        });
    }

    let mut stats = DiffStats {
        equal_units: 0,
        deleted_units: 0,
        inserted_units: 0,
        changed_hunks: 0,
    };
    for r in &rows {
        match r.kind {
            DiffKind::Equal => stats.equal_units += 1,
            DiffKind::Delete => {
                stats.deleted_units += 1;
                stats.changed_hunks += 1;
            }
            DiffKind::Insert => {
                stats.inserted_units += 1;
                stats.changed_hunks += 1;
            }
            DiffKind::Replace => {
                stats.deleted_units += 1;
                stats.inserted_units += 1;
                stats.changed_hunks += 1;
            }
        }
    }
    (rows, stats)
}

/// Compare two arbitrary raw byte buffers using insertion/deletion-aware diffing
/// (Line, Word, Byte, or Structured HTTP mode) with optional volatile-field masking.
/// Original buffers are never modified.
pub fn compare_messages(
    left: &[u8],
    right: &[u8],
    mode: DiffMode,
    mask: &MaskConfig,
) -> CompareResult {
    let left_sha256 = sha256_hex(left);
    let right_sha256 = sha256_hex(right);
    let identical = left == right;

    let (left_m, mut masks_l, mut warn_l) = apply_masks(left, mask);
    let (right_m, masks_r, warn_r) = apply_masks(right, mask);
    for m in masks_r {
        if !masks_l.contains(&m) {
            masks_l.push(m);
        }
    }
    for w in warn_r {
        if !warn_l.contains(&w) {
            warn_l.push(w);
        }
    }
    let identical_after_masking = left_m == right_m;

    if mode == DiffMode::Structured {
        let (structured, stats) = build_structured_diff(&left_m, &right_m);
        return CompareResult {
            mode,
            left_byte_len: left.len(),
            right_byte_len: right.len(),
            left_sha256,
            right_sha256,
            identical,
            identical_after_masking,
            masks_applied: masks_l,
            mask_warnings: warn_l,
            truncated: false,
            stats,
            hunks: Vec::new(),
            structured,
        };
    }

    let (a_tokens, b_tokens, include_hex) = match mode {
        DiffMode::Line => (
            split_lines_lossless(&left_m),
            split_lines_lossless(&right_m),
            false,
        ),
        DiffMode::Word => (tokenize_words(&left_m), tokenize_words(&right_m), false),
        DiffMode::Byte => (
            left_m.iter().map(|&b| vec![b]).collect::<Vec<_>>(),
            right_m.iter().map(|&b| vec![b]).collect::<Vec<_>>(),
            true,
        ),
        DiffMode::Structured => unreachable!(),
    };

    let mut truncated = false;
    let (a_slice, b_slice) = if a_tokens.len() > MAX_DIFF_UNITS || b_tokens.len() > MAX_DIFF_UNITS {
        truncated = true;
        (
            &a_tokens[..a_tokens.len().min(MAX_DIFF_UNITS)],
            &b_tokens[..b_tokens.len().min(MAX_DIFF_UNITS)],
        )
    } else {
        (&a_tokens[..], &b_tokens[..])
    };

    let (edits, myers_trunc) = myers_diff(a_slice, b_slice, MAX_MYERS_EDIT_DISTANCE);
    truncated |= myers_trunc;
    let (hunks, stats) = build_hunks_from_tokens(a_slice, b_slice, &edits, include_hex);

    CompareResult {
        mode,
        left_byte_len: left.len(),
        right_byte_len: right.len(),
        left_sha256,
        right_sha256,
        identical,
        identical_after_masking,
        masks_applied: masks_l,
        mask_warnings: warn_l,
        truncated,
        stats,
        hunks,
        structured: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_and_word_diffs_handle_insertions_without_cascading_mismatch() {
        // Inserting a single line at the top must NOT mark all following unchanged lines as different.
        let left = b"line1\nline2\nline3\nline4\n";
        let right = b"INSERTED\nline1\nline2\nline3\nline4\n";
        let res = compare_messages(left, right, DiffMode::Line, &MaskConfig::default());
        assert!(!res.identical);
        assert_eq!(res.stats.inserted_units, 1);
        assert_eq!(res.stats.deleted_units, 0);
        assert_eq!(res.stats.equal_units, 4);
        assert_eq!(res.hunks.len(), 2);
        assert_eq!(res.hunks[0].kind, DiffKind::Insert);
        assert_eq!(res.hunks[0].right_text, "INSERTED\n");
        assert_eq!(res.hunks[1].kind, DiffKind::Equal);

        // Word-level diff identifies exact inserted/replaced tokens
        let w_left = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello world";
        let w_right = b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\nhello brave world";
        let wres = compare_messages(w_left, w_right, DiffMode::Word, &MaskConfig::default());
        assert!(wres.hunks.iter().any(|h| h.kind == DiffKind::Insert && h.right_text.contains("brave")));
        assert!(wres.hunks.iter().any(|h| h.kind == DiffKind::Equal && h.left_text.contains("world")));
    }

    #[test]
    fn byte_diff_handles_binary_and_volatile_masking_preserves_originals() {
        let a = b"HTTP/1.1 200 OK\r\nDate: Mon, 01 Jan 2026 00:00:00 GMT\r\nX-Request-Id: req-111\r\n\r\n\x00\x01\xfe\xff";
        let b = b"HTTP/1.1 200 OK\r\nDate: Tue, 02 Jan 2026 00:00:00 GMT\r\nX-Request-Id: req-222\r\n\r\n\x00\x01\xfe\xff";

        // Unmasked: detects differences
        let raw_cmp = compare_messages(a, b, DiffMode::Byte, &MaskConfig::default());
        assert!(!raw_cmp.identical);
        assert!(!raw_cmp.identical_after_masking);
        assert_ne!(raw_cmp.left_sha256, raw_cmp.right_sha256);

        // Masked volatile headers: identical after masking, while original hashes & lengths remain intact!
        let masked_cmp = compare_messages(
            a,
            b,
            DiffMode::Byte,
            &MaskConfig {
                mask_volatile_headers: true,
                mask_headers: Vec::new(),
                mask_regexes: Vec::new(),
            },
        );
        assert!(!masked_cmp.identical);
        assert!(masked_cmp.identical_after_masking);
        assert_eq!(masked_cmp.stats.changed_hunks, 0);
        assert_eq!(masked_cmp.left_sha256, raw_cmp.left_sha256);
        assert_eq!(masked_cmp.right_sha256, raw_cmp.right_sha256);
        assert!(masked_cmp.masks_applied.contains(&"header:date".to_string()));
        assert!(masked_cmp.masks_applied.contains(&"header:x-request-id".to_string()));

        // Byte diff on actual binary change shows exact hex
        let bin1 = b"\x00\x10\x20\x30";
        let bin2 = b"\x00\x10\xff\x20\x30";
        let bcmp = compare_messages(bin1, bin2, DiffMode::Byte, &MaskConfig::default());
        assert_eq!(bcmp.stats.inserted_units, 1);
        assert_eq!(bcmp.stats.deleted_units, 0);
        let ins = bcmp.hunks.iter().find(|h| h.kind == DiffKind::Insert).unwrap();
        assert_eq!(ins.right_hex.as_deref(), Some("ff"));
    }

    #[test]
    fn structured_diff_compares_headers_query_and_json_fields() {
        let req1 = b"POST /items?sort=asc HTTP/1.1\r\nHost: app.local\r\nContent-Type: application/json\r\n\r\n{\"role\":\"user\",\"id\":1}";
        let req2 = b"POST /items?sort=desc HTTP/1.1\r\nHost: app.local\r\nContent-Type: application/json\r\n\r\n{\"role\":\"admin\",\"id\":1}";
        let res = compare_messages(req1, req2, DiffMode::Structured, &MaskConfig::default());
        assert!(res
            .structured
            .iter()
            .any(|r| r.section == "query" && r.name == "sort" && r.kind == DiffKind::Replace));
        assert!(res
            .structured
            .iter()
            .any(|r| r.section == "json" && r.name == "role" && r.kind == DiffKind::Replace));
        assert!(res
            .structured
            .iter()
            .any(|r| r.section == "json" && r.name == "id" && r.kind == DiffKind::Equal));
    }
}
