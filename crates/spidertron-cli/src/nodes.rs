//! Finding the local node to talk to, and the `nodes` command.
//!
//! Without `--api-url` or `SPIDERTRON_API_URL` the CLI reads the local discovery records
//! (`spidertron_core::node_discovery`): one live node is used; none falls back to the old
//! default address; several pick the one on the default address, or ask the caller to choose.

use crate::Cli;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use spidertron_core::node_discovery::{
    choose_node, default_nodes_dir, discover, same_api_address, Discovery, NodeChoice, NodeRecord,
    DEFAULT_API_URL,
};
use std::sync::OnceLock;
use std::time::Duration;

/// Health checks are loopback round trips; a node that takes longer is treated as absent.
const PROBE_TIMEOUT: Duration = Duration::from_millis(800);

/// The Control API this run talks to and how it was chosen.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedApi {
    pub url: String,
    /// The discovery record of the chosen node, when discovery chose it.
    pub record: Option<NodeRecord>,
    /// Given with `--api-url` or `SPIDERTRON_API_URL`.
    pub explicit: bool,
}

static RESOLVED: OnceLock<std::result::Result<ResolvedApi, String>> = OnceLock::new();

pub(crate) fn explicit_api_url(cli: &Cli) -> Option<String> {
    cli.api_url.as_deref().map(str::trim).filter(|url| !url.is_empty()).map(str::to_string)
}

/// Scans the discovery directory. Blocking socket calls, kept off the async workers.
pub(crate) fn scan() -> Discovery {
    let dir = default_nodes_dir();
    let run = move || discover(&dir, PROBE_TIMEOUT);
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(run),
        _ => run(),
    }
}

/// Decided once per run, so a note about other nodes is printed once.
pub(crate) fn resolve_api(cli: &Cli) -> Result<ResolvedApi> {
    RESOLVED.get_or_init(|| compute(cli)).clone().map_err(|e| anyhow!(e))
}

fn compute(cli: &Cli) -> std::result::Result<ResolvedApi, String> {
    if let Some(url) = explicit_api_url(cli) {
        return Ok(ResolvedApi { url, record: None, explicit: true });
    }
    let found = scan();
    let choice = choose_node(&found.live);
    if let NodeChoice::DefaultAmongSeveral { chosen, others } = &choice {
        eprintln!(
            "note: {} other Spidertron node(s) are running; using the {} on the default address {} (see `spidertron nodes`, choose with --api-url)",
            others.len(), chosen.kind.as_str(), chosen.api_url
        );
    }
    from_choice(choice)
}

pub(crate) fn from_choice(choice: NodeChoice) -> std::result::Result<ResolvedApi, String> {
    match choice {
        NodeChoice::Default => Ok(ResolvedApi { url: DEFAULT_API_URL.to_string(), record: None, explicit: false }),
        NodeChoice::Only(record) | NodeChoice::DefaultAmongSeveral { chosen: record, .. } => {
            Ok(ResolvedApi { url: record.api_url.clone(), record: Some(record), explicit: false })
        }
        NodeChoice::Ambiguous(list) => Err(ambiguous_message(&list)),
    }
}

pub(crate) fn ambiguous_message(list: &[NodeRecord]) -> String {
    let lines: Vec<String> = list.iter().map(|r| format!("  {}", r.describe())).collect();
    format!(
        "{} Spidertron nodes are running and none uses the default address {DEFAULT_API_URL}; \
         choose one with --api-url <URL> or SPIDERTRON_API_URL:\n{}",
        list.len(), lines.join("\n")
    )
}

/// The discovery record for `url`, when a live node has one.
pub(crate) fn record_for_url(url: &str) -> Option<NodeRecord> {
    scan().live.into_iter().find(|r| same_api_address(&r.api_url, url))
}

fn record_json(record: &NodeRecord, selected: Option<&str>) -> Value {
    let mut value = serde_json::to_value(record).unwrap_or(Value::Null);
    value["default_address"] = json!(record.on_default_address());
    value["selected"] = json!(selected.is_some_and(|url| same_api_address(url, &record.api_url)));
    value
}

/// `spidertron nodes`: the live local nodes and which one the CLI would use.
pub(crate) fn run_nodes(cli: &Cli) -> Result<()> {
    let dir = default_nodes_dir();
    let found = scan();
    let explicit = explicit_api_url(cli);
    let choice = choose_node(&found.live);
    let selected = explicit.clone().or_else(|| choice.api_url());
    if cli.json {
        let out = json!({
            "nodes_dir": dir.display().to_string(),
            "nodes": found.live.iter().map(|r| record_json(r, selected.as_deref())).collect::<Vec<_>>(),
            "not_answering": found.unconfirmed,
            "removed_stale_records": found.removed_stale,
            "explicit_api_url": explicit,
            "selected_api_url": selected,
            "default_api_url": DEFAULT_API_URL,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    if found.live.is_empty() {
        println!("No running Spidertron node has a discovery record in {}.", dir.display());
    } else {
        println!("{:<8} {:<10} {:<28} {:<22} NOTE", "KIND", "VERSION", "CONTROL API", "PROXY");
        for r in &found.live {
            let mut notes = Vec::new();
            if r.on_default_address() {
                notes.push("default address");
            }
            if selected.as_deref().is_some_and(|url| same_api_address(url, &r.api_url)) {
                notes.push("used by this CLI");
            }
            println!("{:<8} {:<10} {:<28} {:<22} {}", r.kind.as_str(), r.version, r.api_url,
                r.proxy_addrs.join(","), notes.join(", "));
        }
    }
    for r in &found.unconfirmed {
        println!("not answering (process {} runs, but {} did not confirm it): {}", r.pid, r.api_url, r.describe());
    }
    match (&explicit, &choice) {
        (Some(url), _) => println!("This CLI uses {url} (from --api-url or SPIDERTRON_API_URL)."),
        (None, NodeChoice::Ambiguous(_)) => println!("Several nodes and none on {DEFAULT_API_URL}: pass --api-url <URL> or set SPIDERTRON_API_URL."),
        (None, NodeChoice::Default) => println!("Without --api-url this CLI uses {DEFAULT_API_URL}."),
        (None, _) => println!("Without --api-url this CLI uses {}.", selected.unwrap_or_default()),
    }
    Ok(())
}

/// A lifetime such as `24h`, `30m`, `7d`, `3600` (seconds), or `never`. `None` means no expiry.
pub(crate) fn parse_lifetime(text: &str) -> Result<Option<i64>> {
    let t = text.trim().to_ascii_lowercase();
    if matches!(t.as_str(), "never" | "none" | "no-expiry" | "0") {
        return Ok(None);
    }
    let (digits, unit) = match t.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => t.split_at(i),
        None => (t.as_str(), "s"),
    };
    let n: i64 = digits.parse().map_err(|_| anyhow!("lifetime '{text}' is not like 24h, 30m, 7d, 3600 or never"))?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(anyhow!("lifetime '{text}' is not like 24h, 30m, 7d, 3600 or never")),
    };
    Ok(Some(n.saturating_mul(mult)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use spidertron_core::node_discovery::{NodeKind, RECORD_FORMAT};

    fn record(api: &str) -> NodeRecord {
        NodeRecord {
            format: RECORD_FORMAT, instance_id: "x".into(), pid: 1, kind: NodeKind::Desktop, version: "1.2.3".into(),
            started_at_ms: 0, api_url: api.into(), proxy_addrs: vec!["127.0.0.1:42457".into()],
        }
    }

    #[test]
    fn lifetimes_parse_in_the_units_people_type() {
        assert_eq!(parse_lifetime("24h").unwrap(), Some(86_400));
        assert_eq!(parse_lifetime("30m").unwrap(), Some(1_800));
        assert_eq!(parse_lifetime("7d").unwrap(), Some(604_800));
        assert_eq!(parse_lifetime("3600").unwrap(), Some(3_600));
        assert_eq!(parse_lifetime(" Never ").unwrap(), None);
        assert_eq!(parse_lifetime("0").unwrap(), None);
        assert!(parse_lifetime("1w").is_err() && parse_lifetime("h").is_err() && parse_lifetime("").is_err());
    }

    #[test]
    fn choices_map_to_urls_or_an_error_that_lists_the_nodes() {
        let only = record("http://127.0.0.1:38669");
        assert_eq!(from_choice(NodeChoice::Default).unwrap().url, DEFAULT_API_URL);
        let picked = from_choice(NodeChoice::Only(only.clone())).unwrap();
        assert_eq!((picked.url.as_str(), picked.record.is_some(), picked.explicit), ("http://127.0.0.1:38669", true, false));
        let other = record("http://127.0.0.1:40000");
        let err = from_choice(NodeChoice::Ambiguous(vec![only, other])).unwrap_err();
        assert!(err.contains("2 Spidertron nodes") && err.contains("--api-url") && err.contains("SPIDERTRON_API_URL"), "{err}");
        assert!(err.contains("desktop v1.2.3 at http://127.0.0.1:38669 (proxy 127.0.0.1:42457)") && err.contains("http://127.0.0.1:40000"), "{err}");
    }
}
