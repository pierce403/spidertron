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

/// Generate deterministic payload permutations for all four Intruder/Automate modes.
pub fn generate_cases(
    template_raw: &[u8],
    mode: AttackMode,
    payload_sets: &[Vec<String>],
) -> Vec<FuzzCase> {
    let parts = parse_template(template_raw);
    let positions = parts.originals.len();
    if positions == 0 || payload_sets.is_empty() {
        return Vec::new();
    }

    let mut cases = Vec::new();
    let mut iter_idx = 0usize;

    match mode {
        AttackMode::Sniper => {
            let list = &payload_sets[0];
            for pos_idx in 0..positions {
                for payload in list {
                    let mut reps = parts.originals.clone();
                    reps[pos_idx] = payload.as_bytes().to_vec();
                    cases.push(FuzzCase {
                        iteration: iter_idx,
                        payloads: vec![payload.clone()],
                        raw_request: parts.render(&reps),
                    });
                    iter_idx += 1;
                }
            }
        }
        AttackMode::BatteringRam => {
            let list = &payload_sets[0];
            for payload in list {
                let reps = vec![payload.as_bytes().to_vec(); positions];
                cases.push(FuzzCase {
                    iteration: iter_idx,
                    payloads: vec![payload.clone()],
                    raw_request: parts.render(&reps),
                });
                iter_idx += 1;
            }
        }
        AttackMode::Pitchfork => {
            let count = (0..positions)
                .map(|i| payload_sets.get(i).map(|s| s.len()).unwrap_or(0))
                .min()
                .unwrap_or(0);
            for row in 0..count {
                let mut payloads = Vec::with_capacity(positions);
                let mut reps = Vec::with_capacity(positions);
                for pos_idx in 0..positions {
                    let p = &payload_sets[pos_idx][row];
                    payloads.push(p.clone());
                    reps.push(p.as_bytes().to_vec());
                }
                cases.push(FuzzCase {
                    iteration: iter_idx,
                    payloads,
                    raw_request: parts.render(&reps),
                });
                iter_idx += 1;
            }
        }
        AttackMode::ClusterBomb => {
            let mut lists: Vec<&[String]> = Vec::with_capacity(positions);
            for i in 0..positions {
                let Some(set) = payload_sets.get(i) else {
                    return Vec::new();
                };
                if set.is_empty() {
                    return Vec::new();
                }
                lists.push(set.as_slice());
            }
            let mut acc: Vec<String> = Vec::with_capacity(positions);
            cartesian_recurse(&parts, &lists, 0, &mut acc, &mut cases, &mut iter_idx);
        }
    }

    cases
}

fn cartesian_recurse(
    parts: &TemplateParts,
    lists: &[&[String]],
    depth: usize,
    acc: &mut Vec<String>,
    out: &mut Vec<FuzzCase>,
    iter_idx: &mut usize,
) {
    if depth == lists.len() {
        let reps: Vec<Vec<u8>> = acc.iter().map(|s| s.as_bytes().to_vec()).collect();
        out.push(FuzzCase {
            iteration: *iter_idx,
            payloads: acc.clone(),
            raw_request: parts.render(&reps),
        });
        *iter_idx += 1;
        return;
    }
    for item in lists[depth] {
        acc.push(item.clone());
        cartesian_recurse(parts, lists, depth + 1, acc, out, iter_idx);
        acc.pop();
    }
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

        let bomb = generate_cases(tpl, AttackMode::ClusterBomb, &[set1, set2]);
        assert_eq!(bomb.len(), 6);
        assert!(String::from_utf8_lossy(&bomb[5].raw_request).contains("a=y&b=30"));
    }
}
