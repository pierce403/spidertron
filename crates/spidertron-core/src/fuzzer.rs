use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttackMode {
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}

impl AttackMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            AttackMode::Sniper => "sniper",
            AttackMode::BatteringRam => "battering_ram",
            AttackMode::Pitchfork => "pitchfork",
            AttackMode::ClusterBomb => "cluster_bomb",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "battering_ram" => AttackMode::BatteringRam,
            "pitchfork" => AttackMode::Pitchfork,
            "cluster_bomb" => AttackMode::ClusterBomb,
            _ => AttackMode::Sniper,
        }
    }
}

/// Marker delimiters for payload positions inside raw request templates: `§base§`.
pub const MARKER: &str = "§";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateParts {
    /// Alternating static byte segments (`len == originals.len() + 1`).
    pub segments: Vec<Vec<u8>>,
    /// Original baseline values inside each `§...§` marker.
    pub originals: Vec<Vec<u8>>,
}

pub fn parse_template(raw: &[u8]) -> TemplateParts {
    let marker = MARKER.as_bytes();
    let mut segments = Vec::new();
    let mut originals = Vec::new();
    let mut pos = 0usize;
    let mut in_marker = false;
    let mut start = 0usize;

    while pos + marker.len() <= raw.len() {
        if &raw[pos..pos + marker.len()] == marker {
            if !in_marker {
                segments.push(raw[start..pos].to_vec());
                in_marker = true;
            } else {
                originals.push(raw[start..pos].to_vec());
                in_marker = false;
            }
            pos += marker.len();
            start = pos;
        } else {
            pos += 1;
        }
    }

    if in_marker {
        // Unclosed marker — treat remaining bytes as part of the last static segment
        if let Some(last) = segments.last_mut() {
            last.extend_from_slice(marker);
            last.extend_from_slice(&raw[start..]);
        } else {
            segments.push(raw.to_vec());
        }
    } else {
        segments.push(raw[start..].to_vec());
    }

    TemplateParts { segments, originals }
}

impl TemplateParts {
    pub fn render(&self, replacements: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, seg) in self.segments.iter().enumerate() {
            out.extend_from_slice(seg);
            if i < self.originals.len() {
                if let Some(rep) = replacements.get(i) {
                    out.extend_from_slice(rep);
                } else {
                    out.extend_from_slice(&self.originals[i]);
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuzzCase {
    pub iteration: usize,
    pub payloads: Vec<String>,
    pub raw_request: Vec<u8>,
}

/// Compute exact saturating total workload cardinality (`u128`) in O(positions) time and O(1) memory
/// without materializing a single case.
pub fn estimate_total_cases(
    template_raw: &[u8],
    mode: AttackMode,
    payload_sets: &[Vec<String>],
) -> u128 {
    let parts = parse_template(template_raw);
    estimate_total_cases_parts(&parts, mode, payload_sets)
}

pub fn estimate_total_cases_parts(
    parts: &TemplateParts,
    mode: AttackMode,
    payload_sets: &[Vec<String>],
) -> u128 {
    let positions = parts.originals.len();
    if positions == 0 || payload_sets.is_empty() {
        return 0;
    }
    match mode {
        AttackMode::Sniper => (positions as u128).saturating_mul(payload_sets[0].len() as u128),
        AttackMode::BatteringRam => payload_sets[0].len() as u128,
        AttackMode::Pitchfork => (0..positions)
            .map(|i| payload_sets.get(i).map(|s| s.len() as u128).unwrap_or(0))
            .min()
            .unwrap_or(0),
        AttackMode::ClusterBomb => {
            let mut total: u128 = 1;
            for i in 0..positions {
                let len = payload_sets.get(i).map(|s| s.len() as u128).unwrap_or(0);
                if len == 0 {
                    return 0;
                }
                total = total.saturating_mul(len);
            }
            total
        }
    }
}

/// O(1)-memory lazy streaming generator for all four Intruder/Automate attack modes.
/// Supports instant O(positions) random-access seeking via `starting_at(iteration)` for
/// durable checkpoint resume over arbitrarily huge Cartesian spaces without allocating a `Vec`.
#[derive(Debug, Clone)]
pub struct FuzzCaseIter {
    parts: TemplateParts,
    mode: AttackMode,
    payload_sets: Vec<Vec<String>>,
    total: u128,
    next_index: u128,
}

impl FuzzCaseIter {
    pub fn new(template_raw: &[u8], mode: AttackMode, payload_sets: Vec<Vec<String>>) -> Self {
        Self::starting_at(template_raw, mode, payload_sets, 0)
    }

    pub fn starting_at(
        template_raw: &[u8],
        mode: AttackMode,
        payload_sets: Vec<Vec<String>>,
        start_index: u128,
    ) -> Self {
        let parts = parse_template(template_raw);
        let total = estimate_total_cases_parts(&parts, mode, &payload_sets);
        Self {
            parts,
            mode,
            payload_sets,
            total,
            next_index: start_index.min(total),
        }
    }

    pub fn total_cases(&self) -> u128 {
        self.total
    }

    pub fn current_index(&self) -> u128 {
        self.next_index
    }

    /// Deterministically synthesize case #`idx` in O(positions) time and O(1) memory.
    pub fn case_at(&self, idx: u128) -> Option<FuzzCase> {
        if idx >= self.total {
            return None;
        }
        let positions = self.parts.originals.len();
        if positions == 0 || self.payload_sets.is_empty() {
            return None;
        }
        let iteration = usize::try_from(idx).unwrap_or(usize::MAX);

        match self.mode {
            AttackMode::Sniper => {
                let list = &self.payload_sets[0];
                let list_len = list.len() as u128;
                if list_len == 0 {
                    return None;
                }
                let pos_idx = (idx / list_len) as usize;
                let item_idx = (idx % list_len) as usize;
                let payload = &list[item_idx];
                let mut reps = self.parts.originals.clone();
                reps[pos_idx] = payload.as_bytes().to_vec();
                Some(FuzzCase {
                    iteration,
                    payloads: vec![payload.clone()],
                    raw_request: self.parts.render(&reps),
                })
            }
            AttackMode::BatteringRam => {
                let list = &self.payload_sets[0];
                let payload = list.get(idx as usize)?;
                let reps = vec![payload.as_bytes().to_vec(); positions];
                Some(FuzzCase {
                    iteration,
                    payloads: vec![payload.clone()],
                    raw_request: self.parts.render(&reps),
                })
            }
            AttackMode::Pitchfork => {
                let row = idx as usize;
                let mut payloads = Vec::with_capacity(positions);
                let mut reps = Vec::with_capacity(positions);
                for pos_idx in 0..positions {
                    let p = self.payload_sets.get(pos_idx)?.get(row)?;
                    payloads.push(p.clone());
                    reps.push(p.as_bytes().to_vec());
                }
                Some(FuzzCase {
                    iteration,
                    payloads,
                    raw_request: self.parts.render(&reps),
                })
            }
            AttackMode::ClusterBomb => {
                // Mixed-radix decomposition from rightmost position to leftmost
                // (matches exact lexicographic DFS ordering of nested loops!)
                let mut rem = idx;
                let mut indices = vec![0usize; positions];
                for pos_idx in (0..positions).rev() {
                    let base = self.payload_sets.get(pos_idx)?.len() as u128;
                    if base == 0 {
                        return None;
                    }
                    indices[pos_idx] = (rem % base) as usize;
                    rem /= base;
                }
                let mut payloads = Vec::with_capacity(positions);
                let mut reps = Vec::with_capacity(positions);
                for pos_idx in 0..positions {
                    let p = &self.payload_sets[pos_idx][indices[pos_idx]];
                    payloads.push(p.clone());
                    reps.push(p.as_bytes().to_vec());
                }
                Some(FuzzCase {
                    iteration,
                    payloads,
                    raw_request: self.parts.render(&reps),
                })
            }
        }
    }
}

impl Iterator for FuzzCaseIter {
    type Item = FuzzCase;

    fn next(&mut self) -> Option<Self::Item> {
        let case = self.case_at(self.next_index)?;
        self.next_index += 1;
        Some(case)
    }
}

/// Generate deterministic payload permutations for all four Intruder/Automate modes.
/// Prefer `FuzzCaseIter` for streaming/bounded-memory execution over large payload spaces.
pub fn generate_cases(
    template_raw: &[u8],
    mode: AttackMode,
    payload_sets: &[Vec<String>],
) -> Vec<FuzzCase> {
    FuzzCaseIter::new(template_raw, mode, payload_sets.to_vec()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_four_attack_modes_generate_exact_permutations() {
        let tpl = "GET /items?a=§1§&b=§2§ HTTP/1.1\r\nHost: t\r\n\r\n".as_bytes();
        let set1 = vec!["x".into(), "y".into()];
        let set2 = vec!["10".into(), "20".into(), "30".into()];

        let sniper = generate_cases(tpl, AttackMode::Sniper, &[set1.clone()]);
        assert_eq!(sniper.len(), 4);
        assert!(String::from_utf8_lossy(&sniper[0].raw_request).contains("a=x&b=2"));
        assert!(String::from_utf8_lossy(&sniper[2].raw_request).contains("a=1&b=x"));

        let ram = generate_cases(tpl, AttackMode::BatteringRam, &[set1.clone()]);
        assert_eq!(ram.len(), 2);
        assert!(String::from_utf8_lossy(&ram[1].raw_request).contains("a=y&b=y"));

        let pitch = generate_cases(tpl, AttackMode::Pitchfork, &[set1.clone(), set2.clone()]);
        assert_eq!(pitch.len(), 2);
        assert!(String::from_utf8_lossy(&pitch[1].raw_request).contains("a=y&b=20"));

        let bomb = generate_cases(tpl, AttackMode::ClusterBomb, &[set1.clone(), set2.clone()]);
        assert_eq!(bomb.len(), 6);
        assert_eq!(bomb[0].payloads, vec!["x", "10"]);
        assert_eq!(bomb[3].payloads, vec!["y", "10"]);
        assert!(String::from_utf8_lossy(&bomb[5].raw_request).contains("a=y&b=30"));

        // Checkpoint resume via `starting_at` matches exact tail slice
        let resumed: Vec<FuzzCase> =
            FuzzCaseIter::starting_at(tpl, AttackMode::ClusterBomb, vec![set1, set2], 3).collect();
        assert_eq!(resumed, bomb[3..]);
    }

    #[test]
    fn huge_cartesian_space_iterates_lazily_in_o1_memory() {
        // 1,000 x 1,000 x 1,000 = 1,000,000,000 cases! Eager generation would OOM;
        // lazy `FuzzCaseIter` initializes & seeks instantaneously in O(1) memory.
        let tpl = "GET /k?x=§a§&y=§b§&z=§c§ HTTP/1.1\r\nHost: t\r\n\r\n".as_bytes();
        let list: Vec<String> = (0..1000).map(|i| format!("v{i}")).collect();
        let mut iter = FuzzCaseIter::new(
            tpl,
            AttackMode::ClusterBomb,
            vec![list.clone(), list.clone(), list],
        );
        assert_eq!(iter.total_cases(), 1_000_000_000u128);
        let first = iter.next().unwrap();
        assert_eq!(first.iteration, 0);
        assert_eq!(first.payloads, vec!["v0", "v0", "v0"]);
        let mid = iter.case_at(500_000_000).unwrap();
        assert_eq!(mid.payloads, vec!["v500", "v0", "v0"]);
        let last = iter.case_at(999_999_999).unwrap();
        assert_eq!(last.payloads, vec!["v999", "v999", "v999"]);
        assert!(iter.case_at(1_000_000_000).is_none());
    }
}
