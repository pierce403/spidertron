//! Bounded check for a file-type filter that an encoded null byte defeats.
//!
//! A download handler that answers 403 for a file because of its extension sometimes compares
//! the whole requested name, while the file is opened by a layer that stops at a null byte.
//! Appending an encoded null byte and a permitted extension then returns the denied file.
//! The check only runs on a recorded 403 GET for a file name, takes the permitted extensions
//! from the denial itself or from files served beside it, and confirms a hit with a control
//! request for a file that does not exist.

use crate::events::NodeEvent;
use crate::pools::RequestRateGate;
use crate::scanner::{ActiveScanRequest, ActiveScanSummary};
use crate::scanner_dispatch::{ActiveProbeDispatcher, ProbeDispatch};
use crate::scanner_registry::{ActiveCheckCoverage, CheckCoverageStatus, ACTIVE_CHECK_REGISTRY_VERSION};
use spidertron_core::attribution::{new_id, now_ms};
use spidertron_core::http::{decoded_body_view, find_header_end, parse_raw_response};
use spidertron_store::{ExchangeSummary, FindingRecord, ProjectStore};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync::broadcast;

pub(crate) const CHECK_ID: &str = "active.null_byte_extension_filter_bypass";
const MAX_EXTENSIONS: usize = 2;
const ENCODINGS: [&str; 2] = ["%00", "%2500"];
const SIBLING_PAGE: usize = 1000;

/// The extension of the last path segment: one to eight ASCII alphanumerics after a dot that
/// is not the first byte of the segment.
fn file_extension(path: &str) -> Option<&str> {
    let segment = path.rsplit('/').next()?;
    let (stem, extension) = segment.rsplit_once('.')?;
    (!stem.is_empty()
        && (1..=8).contains(&extension.len())
        && extension.bytes().all(|b| b.is_ascii_alphanumeric()))
    .then_some(extension)
}

/// A recorded request this check can start from: a query-free GET for a file name that the
/// server refused with 403.
pub(crate) fn is_candidate(exchange: &ExchangeSummary) -> bool {
    exchange.method.eq_ignore_ascii_case("GET")
        && exchange.status_code == Some(403)
        && exchange.query.is_empty()
        && exchange.path.len() <= 1024
        && !exchange.path.contains('%')
        && file_extension(&exchange.path).is_some()
}

/// Extensions a denial message names, such as "only .md and .pdf files are allowed". A token
/// counts when the dot does not follow a letter or digit, so file names and version numbers
/// in the same text are not read as extensions.
fn extensions_named_in(text: &str, exclude: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut found: Vec<String> = Vec::new();
    let mut index = 0;
    while index < bytes.len().min(8 * 1024) && found.len() < MAX_EXTENSIONS {
        if bytes[index] == b'.' && (index == 0 || !(bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'.')) {
            let start = index + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_alphanumeric() { end += 1; }
            let token = &text[start..end];
            let bounded = end == bytes.len() || !matches!(bytes[end], b'.' | b'/' | b'_' | b'-');
            if bounded
                && (1..=8).contains(&token.len())
                && token.bytes().any(|b| b.is_ascii_alphabetic())
                && !token.eq_ignore_ascii_case(exclude)
                && !found.iter().any(|known| known.eq_ignore_ascii_case(token))
            {
                found.push(token.to_ascii_lowercase());
            }
            index = end.max(index + 1);
        } else {
            index += 1;
        }
    }
    found
}

fn directory_of(path: &str) -> &str {
    path.rsplit_once('/').map(|(directory, _)| directory).unwrap_or("")
}

/// Extensions of files the same directory served with 200 in recent recorded traffic.
fn sibling_extensions(store: &dyn ProjectStore, base: &ExchangeSummary, exclude: &str, known: &mut Vec<String>) {
    let Ok(rows) = store.list_origin_exchange_summaries_page(
        &base.project_id, &base.scheme, &base.host, base.port, None, SIBLING_PAGE) else { return; };
    let directory = directory_of(&base.path);
    for row in rows {
        if known.len() >= MAX_EXTENSIONS { break; }
        if !row.method.eq_ignore_ascii_case("GET") || row.status_code != Some(200)
            || directory_of(&row.path) != directory || row.path.contains('%') { continue; }
        let Some(extension) = file_extension(&row.path) else { continue; };
        if !extension.eq_ignore_ascii_case(exclude)
            && !known.iter().any(|k| k.eq_ignore_ascii_case(extension)) {
            known.push(extension.to_ascii_lowercase());
        }
    }
}

/// The recorded request with a different origin-form target; every other byte is kept.
fn with_target(raw: &[u8], old_path: &str, new_target: &str) -> Option<Vec<u8>> {
    let line_end = raw.iter().position(|b| *b == b'\n')?;
    let line = &raw[..line_end];
    let first_space = line.iter().position(|b| *b == b' ')?;
    let target_start = first_space + 1;
    let target_len = line[target_start..].iter().position(|b| *b == b' ')?;
    if &line[target_start..target_start + target_len] != old_path.as_bytes() { return None; }
    let mut out = Vec::with_capacity(raw.len() + new_target.len());
    out.extend_from_slice(&raw[..target_start]);
    out.extend_from_slice(new_target.as_bytes());
    out.extend_from_slice(&raw[target_start + target_len..]);
    Some(out)
}

fn response_body(raw: &[u8]) -> Vec<u8> {
    let headers = parse_raw_response(raw).map(|p| p.headers).unwrap_or_default();
    let offset = find_header_end(raw).map(|(_, o, _)| o).unwrap_or(raw.len());
    let mut body = decoded_body_view(raw, &headers, offset);
    body.truncate(256 * 1024);
    body
}

fn status_of(raw: &[u8]) -> Option<u16> {
    parse_raw_response(raw).ok().map(|p| p.status_code)
}

fn stop(summary: &mut ActiveScanSummary, mut coverage: ActiveCheckCoverage,
    status: CheckCoverageStatus, reason: impl Into<String>, incomplete: bool) {
    let reason = reason.into();
    coverage.status = status;
    coverage.reason = Some(reason.clone());
    summary.skipped_checks.push(format!("{CHECK_ID}: {reason}"));
    summary.incomplete |= incomplete;
    summary.check_coverage.push(coverage);
}

/// Runs only this check for a refused file request. At most four probes and one control.
pub(crate) async fn run_extension_filter_scan(
    store: Arc<dyn ProjectStore>, events: broadcast::Sender<NodeEvent>,
    req: ActiveScanRequest, max_probes: usize, rate_gate: Option<&RequestRateGate>,
    cancelled: Option<&AtomicBool>,
) -> Result<ActiveScanSummary, String> {
    let mut summary = ActiveScanSummary {
        check_registry_version: ACTIVE_CHECK_REGISTRY_VERSION, probes_sent: 0,
        findings: Vec::new(), check_coverage: Vec::new(), skipped_checks: Vec::new(), incomplete: false,
    };
    let base = store.get_exchange(&req.project_id, &req.exchange_id)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "baseline exchange disappeared during extension filter audit".to_string())?;
    let mut coverage = ActiveCheckCoverage::new(CHECK_ID, &base.summary.id, "path:file_name");
    if !is_candidate(&base.summary) {
        stop(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "baseline is not a refused query-free GET for a file name", false);
        return Ok(summary);
    }
    let own = file_extension(&base.summary.path).unwrap_or_default().to_string();
    let base_body = response_body(&base.resp_raw);
    let mut extensions = extensions_named_in(&String::from_utf8_lossy(&base_body), &own);
    if extensions.len() < MAX_EXTENSIONS {
        sibling_extensions(store.as_ref(), &base.summary, &own, &mut extensions);
    }
    if extensions.is_empty() {
        stop(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "no permitted extension is named by the refusal or served beside the file", false);
        return Ok(summary);
    }
    if with_target(&base.req_raw, &base.summary.path, &base.summary.path).is_none() {
        stop(&mut summary, coverage, CheckCoverageStatus::Skipped,
            "recorded request line does not carry the recorded path as an origin-form target", false);
        return Ok(summary);
    }
    let dispatcher = ActiveProbeDispatcher {
        store: Arc::clone(&store), events: events.clone(), request: &req,
        baseline: &base, rate_gate, cancelled,
    };
    let directory = directory_of(&base.summary.path).to_string();
    let mut confirmed: Option<(String, String, String)> = None;
    let mut catch_all = false;
    'probes: for extension in &extensions {
        for encoding in ENCODINGS {
            // A hit needs its control as well, so do not start a probe that could not be checked.
            if max_probes.saturating_sub(summary.probes_sent) < 2 {
                stop(&mut summary, coverage, CheckCoverageStatus::Incomplete,
                    "probe and control budget unavailable", true);
                return Ok(summary);
            }
            let target = format!("{}{encoding}.{extension}", base.summary.path);
            let Some(raw) = with_target(&base.req_raw, &base.summary.path, &target) else { continue; };
            let outcome = match dispatcher.send(raw).await? {
                ProbeDispatch::Sent(outcome) => outcome,
                ProbeDispatch::Stopped { status, reason, outcome } => {
                    if let Some(outcome) = outcome {
                        summary.probes_sent += 1;
                        coverage.probe_exchange_ids.push(outcome.exchange.id);
                    }
                    stop(&mut summary, coverage, status, reason, true);
                    return Ok(summary);
                }
            };
            summary.probes_sent += 1;
            coverage.probe_exchange_ids.push(outcome.exchange.id.clone());
            let body = response_body(&outcome.raw_response);
            if status_of(&outcome.raw_response) != Some(200) || body.is_empty() || body == base_body { continue; }
            // The same suffix on a name that does not exist must not also be served.
            let control_target = format!("{directory}/spdr-{}.{own}{encoding}.{extension}", new_id());
            let Some(control_raw) = with_target(&base.req_raw, &base.summary.path, &control_target) else { continue; };
            let control = match dispatcher.send(control_raw).await? {
                ProbeDispatch::Sent(outcome) => outcome,
                ProbeDispatch::Stopped { status, reason, outcome } => {
                    if let Some(outcome) = outcome {
                        summary.probes_sent += 1;
                        coverage.probe_exchange_ids.push(outcome.exchange.id);
                    }
                    stop(&mut summary, coverage, status, reason, true);
                    return Ok(summary);
                }
            };
            summary.probes_sent += 1;
            coverage.probe_exchange_ids.push(control.exchange.id.clone());
            if status_of(&control.raw_response) == Some(200) {
                catch_all = true;
                break 'probes;
            }
            confirmed = Some((outcome.exchange.id, control.exchange.id, encoding.to_string()));
            break 'probes;
        }
    }
    coverage.status = CheckCoverageStatus::Completed;
    if let Some((probe_id, control_id, encoding)) = confirmed {
        let rec = FindingRecord {
            id: new_id(), project_id: req.project_id.clone(),
            exchange_id: Some(probe_id.clone()), rule_id: CHECK_ID.into(),
            title: "File-type filter bypassed with an encoded null byte".into(),
            severity: "high".into(), category: "access_control".into(),
            confidence: "high".into(),
            description: "A file the server refused with 403 was returned with 200 when an encoded null byte and a permitted extension were appended to its name, while the same suffix on a name that does not exist was not served. Other refused files in this directory are likely readable the same way.".into(),
            evidence: format!("Baseline exchange {} returned 403; probe exchange {probe_id} with {encoding} and a permitted extension appended returned 200 with a different body; control exchange {control_id} for a missing name did not return 200. File contents omitted; exact bytes remain in local exchanges.",
                base.summary.id),
            remediation: "Reject request paths containing null bytes after decoding, validate the final resolved file name rather than the requested string, and serve downloads from an explicit allowlist.".into(),
            status: "open".into(), actor_name: req.attribution.actor_name.clone(),
            actor_kind: req.attribution.actor_kind.clone(), task_id: req.attribution.task_id.clone(),
            created_at_ms: now_ms(),
        };
        match store.insert_finding(&rec) {
            Ok(saved) => {
                let _ = events.send(NodeEvent::FindingRecorded(saved.clone()));
                coverage.finding_ids.push(saved.id.clone());
                summary.findings.push(saved);
            }
            Err(_) => {
                coverage.status = CheckCoverageStatus::Error;
                coverage.reason = Some("finding could not be persisted".into());
                summary.incomplete = true;
            }
        }
    } else if catch_all {
        coverage.reason = Some("a missing name with the same suffix was also served, so the response does not show a bypass".into());
    } else {
        coverage.reason = Some("no null-byte suffix turned the refusal into a different successful response".into());
    }
    summary.check_coverage.push(coverage);
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::{extensions_named_in, file_extension, with_target};

    #[test]
    fn extension_is_read_from_the_last_segment_only() {
        assert_eq!(file_extension("/files/report.md.bak"), Some("bak"));
        assert_eq!(file_extension("/files/archive.tar.gz"), Some("gz"));
        assert_eq!(file_extension("/v1.2/files"), None);
        assert_eq!(file_extension("/files/.hidden"), None);
        assert_eq!(file_extension("/files/name."), None);
        assert_eq!(file_extension("/files/name.toolongextension"), None);
        assert_eq!(file_extension("/files/na.m-e"), None);
    }

    #[test]
    fn permitted_extensions_come_from_the_refusal_not_from_file_names() {
        let text = "<h1>Error: Only .md and .pdf files are allowed!</h1> at check (/srv/app/files.js:59:18) Express 4.21.0 for backup.bak";
        assert_eq!(extensions_named_in(text, "bak"), vec!["md", "pdf"]);
        // The refused file's own extension, numbers and repeated names are not candidates.
        assert_eq!(extensions_named_in("Allowed: .PDF, .pdf, .7 and .bak", "bak"), vec!["pdf"]);
        assert!(extensions_named_in("Forbidden. See docs/index.html or ../up", "bak").is_empty());
        assert!(extensions_named_in("", "bak").is_empty());
    }

    #[test]
    fn target_replacement_keeps_every_other_byte() {
        let raw = b"GET /files/a.bak HTTP/1.1\r\nHost: t\r\nX-Dup: one\r\nX-Dup: two\r\n\r\n";
        assert_eq!(with_target(raw, "/files/a.bak", "/files/a.bak%2500.md").unwrap(),
            b"GET /files/a.bak%2500.md HTTP/1.1\r\nHost: t\r\nX-Dup: one\r\nX-Dup: two\r\n\r\n");
        assert!(with_target(raw, "/files/other.bak", "/x").is_none());
        assert!(with_target(b"GET http://t/files/a.bak HTTP/1.1\r\n\r\n", "/files/a.bak", "/x").is_none());
        assert!(with_target(b"broken", "/files/a.bak", "/x").is_none());
    }
}
