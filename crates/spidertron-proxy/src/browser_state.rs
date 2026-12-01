//! Bounded, job-local browser coverage graph. Identity uses rendered semantics
//! while retaining exact DOM digests and URL samples as separate evidence.

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spidertron_core::attribution::now_ms;
use spidertron_core::crawl::parse_quickscan_target;
use std::sync::OnceLock;

const MAX_STATES: usize = 1024;
const MAX_TRANSITIONS: usize = 2048;
const MAX_SAMPLES: usize = 8;

#[derive(Debug, Clone)]
pub struct BrowserStateObservation {
    pub url: String,
    pub title: String,
    pub visible_text: String,
    pub selected_tabs: Vec<String>,
    pub links: Vec<String>,
    pub forms: Vec<String>,
    pub html: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrowserCoverageGraph {
    pub states: Vec<BrowserCoverageState>,
    pub transitions: Vec<BrowserCoverageTransition>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserCoverageState {
    pub id: String,
    pub canonical_url: String,
    pub url_samples: Vec<String>,
    pub dom_sha256_samples: Vec<String>,
    pub title: String,
    pub selected_tabs: Vec<String>,
    pub depth: u32,
    pub observations: u32,
    pub first_seen_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserCoverageTransition {
    pub from_state_id: String,
    pub to_state_id: String,
    pub action: String,
    pub observations: u32,
    pub url_samples: Vec<String>,
}

impl BrowserCoverageGraph {
    pub fn observe(
        &mut self,
        observation: BrowserStateObservation,
        depth: u32,
        from_state_id: Option<&str>,
        action: &str,
    ) -> Option<String> {
        let canonical_location = canonical_url(&observation.url);
        let mut links: Vec<String> = observation
            .links
            .iter()
            .map(|link| canonical_url(link))
            .collect();
        links.sort();
        links.dedup();
        let mut forms = observation.forms.clone();
        forms.sort();
        forms.dedup();
        let selected_tabs: Vec<String> = observation
            .selected_tabs
            .iter()
            .map(|tab| normalize_text(tab))
            .collect();
        let semantic = serde_json::to_vec(&(
            &canonical_location,
            normalize_text(&observation.title),
            normalize_text(&observation.visible_text),
            &selected_tabs,
            &links,
            &forms,
        ))
        .ok()?;
        let id = sha256(&semantic);
        let dom_sha256 = sha256(observation.html.as_bytes());
        if let Some(state) = self.states.iter_mut().find(|state| state.id == id) {
            state.observations = state.observations.saturating_add(1);
            sample(&mut state.url_samples, &observation.url);
            sample(&mut state.dom_sha256_samples, &dom_sha256);
        } else if self.states.len() < MAX_STATES {
            self.states.push(BrowserCoverageState {
                id: id.clone(),
                canonical_url: canonical_location,
                url_samples: vec![observation.url.clone()],
                dom_sha256_samples: vec![dom_sha256],
                title: observation.title.chars().take(256).collect(),
                selected_tabs: observation.selected_tabs.into_iter().take(8).collect(),
                depth,
                observations: 1,
                first_seen_at_ms: now_ms(),
            });
        } else {
            self.truncated = true;
            return None;
        }

        if let Some(from_state_id) = from_state_id {
            if let Some(edge) = self.transitions.iter_mut().find(|edge| {
                edge.from_state_id == from_state_id
                    && edge.to_state_id == id
                    && edge.action == action
            }) {
                edge.observations = edge.observations.saturating_add(1);
                sample(&mut edge.url_samples, &observation.url);
            } else if self.transitions.len() < MAX_TRANSITIONS {
                self.transitions.push(BrowserCoverageTransition {
                    from_state_id: from_state_id.to_string(),
                    to_state_id: id.clone(),
                    action: action.to_string(),
                    observations: 1,
                    url_samples: vec![observation.url],
                });
            } else {
                self.truncated = true;
            }
        }
        Some(id)
    }
}

fn sample(samples: &mut Vec<String>, value: &str) {
    if samples.len() < MAX_SAMPLES && !samples.iter().any(|sample| sample == value) {
        samples.push(value.to_string());
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn canonical_url(raw: &str) -> String {
    let Ok(target) = parse_quickscan_target(raw) else {
        return raw.to_string();
    };
    let url = target.url;
    let path = url
        .path
        .split('/')
        .map(|segment| {
            if segment.len() >= 10 && segment.chars().all(|ch| ch.is_ascii_digit()) {
                "{number}".to_string()
            } else {
                segment.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    let mut keys: Vec<&str> = url
        .query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| part.split('=').next().unwrap_or(""))
        .collect();
    keys.sort();
    let query = if keys.is_empty() {
        String::new()
    } else {
        format!("?{}", keys.join("&"))
    };
    format!(
        "{}://{}:{}{}{}",
        url.scheme, url.host, url.port, path, query
    )
}

fn normalize_text(raw: &str) -> String {
    static VOLATILE_RE: OnceLock<Regex> = OnceLock::new();
    let volatile = VOLATILE_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:[a-f0-9]{24,}|\d{10,})\b").expect("valid volatile token regex")
    });
    let bounded: String = raw.chars().take(4096).collect();
    volatile
        .replace_all(&bounded.to_ascii_lowercase(), "{volatile}")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(url: &str, text: &str, html: &str) -> BrowserStateObservation {
        BrowserStateObservation {
            url: url.into(),
            title: "Details".into(),
            visible_text: text.into(),
            selected_tabs: vec!["Details".into()],
            links: vec![],
            forms: vec![],
            html: html.into(),
        }
    }

    #[test]
    fn same_url_states_split_and_volatile_urls_merge_with_evidence() {
        let mut graph = BrowserCoverageGraph::default();
        let root = graph
            .observe(
                observation("http://site.test/", "Overview", "<div>Overview</div>"),
                0,
                None,
                "seed",
            )
            .unwrap();
        let tab = graph
            .observe(
                observation("http://site.test/", "Details", "<div>Details</div>"),
                0,
                Some(&root),
                "tab:1",
            )
            .unwrap();
        assert_ne!(root, tab);
        let first = graph
            .observe(
                observation(
                    "http://site.test/item?nonce=one",
                    "Item 1700000000000",
                    "<div>Item 1700000000000</div>",
                ),
                1,
                Some(&tab),
                "navigate",
            )
            .unwrap();
        let second = graph
            .observe(
                observation(
                    "http://site.test/item?nonce=two",
                    "Item 1800000000000",
                    "<div>Item 1800000000000</div>",
                ),
                1,
                Some(&tab),
                "navigate",
            )
            .unwrap();
        assert_eq!(first, second);
        assert_eq!(graph.states.len(), 3);
        let state = graph.states.iter().find(|state| state.id == first).unwrap();
        assert_eq!(state.observations, 2);
        assert_eq!(state.url_samples.len(), 2);
        assert_eq!(state.dom_sha256_samples.len(), 2);
        assert_eq!(graph.transitions.len(), 2);
        assert_eq!(graph.transitions[1].observations, 2);
        let persisted = serde_json::to_string(&graph).unwrap();
        let recovered: BrowserCoverageGraph = serde_json::from_str(&persisted).unwrap();
        assert_eq!(recovered.states.len(), 3);
        assert_eq!(recovered.transitions[1].observations, 2);
    }
}
