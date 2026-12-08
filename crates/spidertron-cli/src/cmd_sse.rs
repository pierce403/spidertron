//! `spidertron sse`: the server-sent events in a captured `text/event-stream` response.
//!
//! With an exchange ID it asks the daemon, which interprets the recorded response; with
//! `--input-file` or `--stdin` it interprets the bytes locally (a whole HTTP response when
//! they start with `HTTP/`, otherwise just the body).

use crate::input::{read_file_bounded, MAX_INPUT_BYTES};
use anyhow::{anyhow, Result};
use serde_json::Value;
use spidertron_core::sse::{parse_event_stream, parse_response_event_stream, SseLimits};
use std::io::{Read, Write};
use std::path::PathBuf;

#[derive(clap::Args, Debug, Clone)]
pub(crate) struct SseArgs {
    /// The exchange whose response holds the event stream
    exchange_id: Option<String>,
    /// Interpret this file instead (an HTTP response, or a bare event-stream body)
    #[arg(long, value_name = "PATH", conflicts_with_all = ["exchange_id", "stdin"])]
    input_file: Option<PathBuf>,
    /// Interpret standard input instead
    #[arg(long, default_value_t = false, conflicts_with = "exchange_id")]
    stdin: bool,
    /// Print only each event's data, one event per line (newlines inside data escaped), for
    /// diffing two streams with `spidertron compare --left-file A --right-file B`
    #[arg(long, default_value_t = false)]
    data_only: bool,
    /// Most events returned
    #[arg(long, default_value_t = 10_000)]
    max_events: usize,
}

pub(crate) async fn run_sse(cli: &crate::Cli, args: SseArgs) -> Result<()> {
    let limits = SseLimits { max_events: args.max_events.max(1), ..SseLimits::default() };
    let report: Value = if let Some(id) = &args.exchange_id {
        let client = crate::ApiClient::new(cli)?;
        let pid = client.resolve_project_id(&cli.project).await?;
        client
            .request_json(
                "GET",
                &format!("/api/projects/{pid}/exchanges/{}/sse?max_events={}", crate::urlencode(id), limits.max_events),
                None,
            )
            .await?
    } else {
        let bytes = if let Some(path) = &args.input_file {
            read_file_bounded(path)?
        } else if args.stdin {
            let mut buf = Vec::new();
            std::io::stdin().lock().take(MAX_INPUT_BYTES + 1).read_to_end(&mut buf)?;
            if buf.len() as u64 > MAX_INPUT_BYTES {
                return Err(anyhow!("standard input is larger than {MAX_INPUT_BYTES} bytes"));
            }
            buf
        } else {
            return Err(anyhow!("give an exchange ID, --input-file or --stdin"));
        };
        if bytes.starts_with(b"HTTP/") {
            serde_json::to_value(parse_response_event_stream(&bytes, &limits))?
        } else {
            serde_json::to_value(parse_event_stream(&bytes, &limits))?
        }
    };
    let events = report.get("events").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut out = std::io::stdout().lock();
    if args.data_only {
        for e in &events {
            let data = e["data"].as_str().unwrap_or_default();
            writeln!(out, "{}", data.replace('\\', "\\\\").replace('\n', "\\n"))?;
        }
        return Ok(());
    }
    if cli.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
        return Ok(());
    }
    for e in &events {
        let mut head = format!("#{} {}", e["index"], e["event"].as_str().unwrap_or("message"));
        let id = e["id"].as_str().unwrap_or_default();
        if !id.is_empty() {
            head.push_str(&format!(" id={id:?}"));
        }
        if let Some(r) = e["retry_ms"].as_u64() {
            head.push_str(&format!(" retry={r}ms"));
        }
        if e["data_is_json"].as_bool() == Some(true) {
            head.push_str(" (json)");
        }
        writeln!(out, "{head}")?;
        for c in e["comments"].as_array().into_iter().flatten() {
            writeln!(out, "  :{}", c.as_str().unwrap_or_default())?;
        }
        for line in e["data"].as_str().unwrap_or_default().split('\n') {
            writeln!(out, "  {line}")?;
        }
    }
    let count = |k: &str| report.get(k).and_then(Value::as_u64).unwrap_or(0);
    let mut tail = format!("{} events, {} comments, {} empty blocks", events.len(), count("comment_count"), count("empty_blocks"));
    if let Some(id) = report.get("last_event_id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        tail.push_str(&format!("; Last-Event-ID on reconnect: {id:?}"));
    }
    if let Some(r) = report.get("reconnection_time_ms").and_then(Value::as_u64) {
        tail.push_str(&format!("; retry {r} ms"));
    }
    writeln!(out, "{tail}")?;
    for w in report.get("warnings").and_then(Value::as_array).into_iter().flatten() {
        eprintln!("warning: {}", w.as_str().unwrap_or_default());
    }
    // A response report already says so in its warnings.
    if report.get("warnings").is_none() && report.get("truncated").and_then(Value::as_bool) == Some(true) {
        eprintln!("warning: limits stopped the parse early; raise --max-events for more");
    }
    if let Some(tail) = report.get("discarded_tail").filter(|t| !t.is_null()) {
        eprintln!("note: {} bytes at the end did not form a complete event and were discarded", tail["length"]);
    }
    Ok(())
}
