//! Server-sent events: interpret a captured `text/event-stream` body as a browser would.
//!
//! This follows the WHATWG HTML Standard's event-stream interpretation (section 9.2.6):
//! one leading BOM is ignored; lines end at CRLF, LF or CR; an empty line dispatches the
//! pending event; a line starting with `:` is a comment; the field name ends at the first
//! colon and one space after it is dropped; a line with no colon is a field with an empty
//! value; `data` lines are joined with LF; `id` values containing NUL are ignored; `retry`
//! is accepted only when it is all ASCII digits; a block with no data dispatches nothing but
//! still commits the last event ID; and whatever is pending when the stream ends (an event
//! without its blank line, or a final line without a line ending) is discarded.
//!
//! The parser works on the raw bytes. Line endings, colons and spaces are ASCII and never
//! occur inside a UTF-8 multi-byte sequence, so splitting the bytes first and then decoding
//! each value (with U+FFFD for invalid sequences) gives the same result as decoding the
//! whole stream first, and the reported offsets point into the original body.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::http::{decoded_body_view_bounded, find_header_end, header_value, parse_raw_response};

/// Bounds on how much of a stream is interpreted.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SseLimits {
    /// Bytes of body interpreted; the rest is ignored and reported as truncated.
    pub max_bytes: usize,
    /// Events returned; parsing stops after this many dispatched events.
    pub max_events: usize,
    /// Comments kept per event (the total is still counted).
    pub max_comments_per_event: usize,
}

impl Default for SseLimits {
    fn default() -> Self {
        Self { max_bytes: 32 * 1024 * 1024, max_events: 10_000, max_comments_per_event: 16 }
    }
}

/// One dispatched event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseEvent {
    /// Position among the dispatched events, from 0.
    pub index: usize,
    /// The event type: the last `event` field of the block, or `message`.
    pub event: String,
    /// The `data` lines joined with LF (the final LF removed).
    pub data: String,
    /// Number of `data` lines in the block.
    pub data_lines: usize,
    /// The event's `lastEventId`: the last event ID buffer when it was dispatched, which an
    /// `id` field in an earlier block may have set.
    pub id: String,
    /// True when this block itself had an accepted `id` field.
    pub id_in_block: bool,
    /// A valid `retry` value (milliseconds) given in this block.
    pub retry_ms: Option<u64>,
    /// Comment lines in this block, without the leading colon (capped).
    pub comments: Vec<String>,
    /// True when `data` parses as JSON (common for LLM token streams).
    pub data_is_json: bool,
    /// Byte range of the block in the body, from its first line to the end of the blank line.
    pub start: usize,
    pub end: usize,
}

/// How often each line ending appeared.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineEndings {
    pub lf: usize,
    pub crlf: usize,
    pub cr: usize,
}

/// What was left when the stream ended: discarded, as the specification requires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscardedTail {
    pub start: usize,
    pub length: usize,
    /// The discarded part held data that would have formed an event with a blank line.
    pub had_data: bool,
    /// The final line had no line ending (it was never interpreted).
    pub partial_line: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseReport {
    pub events: Vec<SseEvent>,
    /// Events per type.
    pub event_types: BTreeMap<String, usize>,
    /// Bytes interpreted.
    pub bytes: usize,
    /// A limit stopped the parse early (bytes or events).
    pub truncated: bool,
    /// The body started with a UTF-8 BOM, which was ignored.
    pub bom: bool,
    /// Some bytes were not valid UTF-8 and were replaced with U+FFFD.
    pub invalid_utf8: bool,
    pub line_endings: LineEndings,
    pub comment_count: usize,
    /// Blocks ended by a blank line that had no data and so dispatched nothing.
    pub empty_blocks: usize,
    /// Field names other than event, data, id and retry (ignored, as the spec says).
    pub ignored_fields: BTreeMap<String, usize>,
    /// `id` fields ignored because they contained NUL.
    pub ignored_ids_with_nul: usize,
    /// `retry` fields ignored because they were not all ASCII digits.
    pub invalid_retry: usize,
    /// The last accepted `retry` value: the reconnection time a browser would use.
    pub reconnection_time_ms: Option<u64>,
    /// The ID a browser would send as `Last-Event-ID` when reconnecting after this stream.
    pub last_event_id: String,
    pub discarded_tail: Option<DiscardedTail>,
}

fn text(bytes: &[u8], report: &mut SseReport) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => {
            report.invalid_utf8 = true;
            String::from_utf8_lossy(bytes).into_owned()
        }
    }
}

/// Interpret an event-stream body (transfer and content codings already removed).
pub fn parse_event_stream(body: &[u8], limits: &SseLimits) -> SseReport {
    let mut report = SseReport::default();
    let input = if body.len() > limits.max_bytes {
        report.truncated = true;
        &body[..limits.max_bytes]
    } else {
        body
    };
    report.bytes = input.len();
    let mut pos = 0usize;
    if input.starts_with(b"\xEF\xBB\xBF") {
        report.bom = true;
        pos = 3;
    }

    // Per-block buffers. The last event ID buffer persists across blocks.
    let mut data = String::new();
    let mut data_lines = 0usize;
    let mut event_type = String::new();
    let mut id_buffer = String::new();
    let mut id_in_block = false;
    let mut retry_in_block: Option<u64> = None;
    let mut comments: Vec<String> = Vec::new();
    let mut block_start: Option<usize> = None;

    while pos < input.len() {
        // Find the end of this line.
        let line_start = pos;
        let mut i = pos;
        while i < input.len() && input[i] != b'\n' && input[i] != b'\r' {
            i += 1;
        }
        if i >= input.len() {
            // A final line without a line ending is never interpreted.
            break;
        }
        let line = &input[line_start..i];
        let next = if input[i] == b'\r' {
            if i + 1 < input.len() && input[i + 1] == b'\n' {
                report.line_endings.crlf += 1;
                i + 2
            } else {
                report.line_endings.cr += 1;
                i + 1
            }
        } else {
            report.line_endings.lf += 1;
            i + 1
        };
        pos = next;

        if line.is_empty() {
            // Dispatch.
            let start = block_start.take().unwrap_or(line_start);
            report.last_event_id = id_buffer.clone();
            if data.is_empty() && data_lines == 0 {
                report.empty_blocks += 1;
            } else {
                if data.ends_with('\n') {
                    data.pop();
                }
                let event = if event_type.is_empty() { "message".to_string() } else { event_type.clone() };
                *report.event_types.entry(event.clone()).or_default() += 1;
                let data_is_json = serde_json::from_str::<serde_json::Value>(&data).is_ok();
                report.events.push(SseEvent {
                    index: report.events.len(),
                    event,
                    data: std::mem::take(&mut data),
                    data_lines,
                    id: id_buffer.clone(),
                    id_in_block,
                    retry_ms: retry_in_block,
                    comments: std::mem::take(&mut comments),
                    data_is_json,
                    start,
                    end: next,
                });
            }
            data.clear();
            data_lines = 0;
            event_type.clear();
            id_in_block = false;
            retry_in_block = None;
            comments.clear();
            if report.events.len() >= limits.max_events {
                if pos < input.len() {
                    report.truncated = true;
                }
                return report;
            }
            continue;
        }

        if block_start.is_none() {
            block_start = Some(line_start);
        }
        if line[0] == b':' {
            report.comment_count += 1;
            if comments.len() < limits.max_comments_per_event {
                let comment = text(&line[1..], &mut report);
                comments.push(comment);
            }
            continue;
        }
        let (name, value) = match line.iter().position(|b| *b == b':') {
            Some(colon) => {
                let mut value = &line[colon + 1..];
                if value.first() == Some(&b' ') {
                    value = &value[1..];
                }
                (&line[..colon], value)
            }
            None => (line, &line[line.len()..]),
        };
        match name {
            b"event" => event_type = text(value, &mut report),
            b"data" => {
                let value = text(value, &mut report);
                data.push_str(&value);
                data.push('\n');
                data_lines += 1;
            }
            b"id" => {
                if value.contains(&0) {
                    report.ignored_ids_with_nul += 1;
                } else {
                    id_buffer = text(value, &mut report);
                    id_in_block = true;
                }
            }
            b"retry" => {
                if !value.is_empty() && value.iter().all(u8::is_ascii_digit) {
                    // Absurdly long digit strings saturate rather than fail.
                    let ms = std::str::from_utf8(value).ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(u64::MAX);
                    report.reconnection_time_ms = Some(ms);
                    retry_in_block = Some(ms);
                } else {
                    report.invalid_retry += 1;
                }
            }
            other => {
                let name = text(other, &mut report);
                if report.ignored_fields.len() < 64 || report.ignored_fields.contains_key(&name) {
                    *report.ignored_fields.entry(name).or_default() += 1;
                }
            }
        }
    }

    let tail_start = block_start.unwrap_or(pos);
    if tail_start < input.len() {
        let partial_line = pos < input.len();
        report.discarded_tail = Some(DiscardedTail {
            start: tail_start,
            length: input.len() - tail_start,
            had_data: data_lines > 0 || (partial_line && input[pos..].starts_with(b"data")),
            partial_line,
        });
    }
    report
}

/// An event-stream report for a captured HTTP response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SseResponseReport {
    pub status_code: Option<u16>,
    pub content_type: String,
    /// The response declared `text/event-stream`.
    pub is_event_stream: bool,
    /// A transfer or content coding could not be fully removed (for example a capture that
    /// ended mid-chunk); the events come from the bytes that could be decoded.
    pub body_decoding_failed: bool,
    #[serde(flatten)]
    pub report: SseReport,
    pub warnings: Vec<String>,
}

/// Interpret the body of a raw HTTP response as an event stream.
pub fn parse_response_event_stream(raw_response: &[u8], limits: &SseLimits) -> SseResponseReport {
    let mut warnings = Vec::new();
    let parsed = parse_raw_response(raw_response).ok();
    let offset = find_header_end(raw_response).map(|(_, o, _)| o).unwrap_or(raw_response.len());
    let (status_code, content_type, body, failed) = match &parsed {
        Some(p) => {
            let ctype = header_value(&p.headers, "content-type").unwrap_or("").to_string();
            let view = decoded_body_view_bounded(raw_response, &p.headers, offset, limits.max_bytes.saturating_add(1));
            if let Some(e) = &view.error {
                warnings.push(format!("body decoding: {e}"));
            }
            (Some(p.status_code), ctype, view.bytes, view.decoding_failed)
        }
        None => {
            warnings.push("the response head could not be parsed; interpreting the bytes after it as the body".into());
            (None, String::new(), raw_response[offset..].to_vec(), false)
        }
    };
    let is_event_stream = content_type
        .split(';')
        .next()
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("text/event-stream"));
    if !is_event_stream {
        warnings.push(format!(
            "Content-Type is {:?}, not text/event-stream; a browser EventSource would refuse this response",
            content_type
        ));
    }
    let report = parse_event_stream(&body, limits);
    if report.truncated {
        warnings.push(format!(
            "only the first {} bytes / {} events were interpreted",
            limits.max_bytes, limits.max_events
        ));
    }
    if let Some(tail) = &report.discarded_tail {
        if tail.had_data {
            warnings.push(format!(
                "the stream ended inside an event ({} bytes at offset {}); it was not dispatched",
                tail.length, tail.start
            ));
        }
    }
    SseResponseReport { status_code, content_type, is_event_stream, body_decoding_failed: failed, report, warnings }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(body: &[u8]) -> SseReport {
        parse_event_stream(body, &SseLimits::default())
    }

    #[test]
    fn data_lines_join_and_types_default_to_message() {
        let r = parse(b"data: first\ndata:second\n\nevent: delta\ndata: {\"t\":1}\n\n");
        assert_eq!(r.events.len(), 2);
        assert_eq!(r.events[0].event, "message");
        assert_eq!(r.events[0].data, "first\nsecond");
        assert_eq!(r.events[0].data_lines, 2);
        assert!(!r.events[0].data_is_json);
        assert_eq!(r.events[1].event, "delta");
        assert_eq!(r.events[1].data, "{\"t\":1}");
        assert!(r.events[1].data_is_json);
        assert_eq!(r.event_types.get("message"), Some(&1));
        assert_eq!(r.event_types.get("delta"), Some(&1));
        assert_eq!((r.events[0].start, r.events[0].end), (0, 25));
        assert_eq!(r.line_endings, LineEndings { lf: 6, crlf: 0, cr: 0 });
        assert!(r.discarded_tail.is_none());
    }

    #[test]
    fn only_one_leading_space_is_stripped_and_colonless_lines_are_empty_fields() {
        let r = parse(b"data:  two spaces\n\ndata\n\ndata\ndata\n\n");
        assert_eq!(r.events[0].data, " two spaces");
        // `data` alone appends an empty line, so the event fires with empty data.
        assert_eq!(r.events[1].data, "");
        assert_eq!(r.events[1].data_lines, 1);
        // Two empty data lines give a single LF after the final one is removed.
        assert_eq!(r.events[2].data, "\n");
        // A colon later in the value is kept.
        let r = parse(b"data: a:b: c\n\n");
        assert_eq!(r.events[0].data, "a:b: c");
    }

    #[test]
    fn cr_lf_and_crlf_endings_are_equivalent_and_counted() {
        let lf = parse(b"event: x\ndata: 1\n\n");
        let crlf = parse(b"event: x\r\ndata: 1\r\n\r\n");
        let cr = parse(b"event: x\rdata: 1\r\r");
        for r in [&lf, &crlf, &cr] {
            assert_eq!(r.events.len(), 1);
            assert_eq!(r.events[0].event, "x");
            assert_eq!(r.events[0].data, "1");
        }
        assert_eq!(crlf.line_endings, LineEndings { lf: 0, crlf: 3, cr: 0 });
        assert_eq!(cr.line_endings, LineEndings { lf: 0, crlf: 0, cr: 3 });
        // Mixed endings in one stream, including CR then LF across a "line" boundary.
        let mixed = parse(b"data: a\rdata: b\ndata: c\r\n\n");
        assert_eq!(mixed.events[0].data, "a\nb\nc");
        assert_eq!(mixed.line_endings, LineEndings { lf: 2, crlf: 1, cr: 1 });
    }

    #[test]
    fn a_leading_bom_is_ignored_once() {
        let r = parse(b"\xEF\xBB\xBFdata: x\n\n");
        assert!(r.bom);
        assert_eq!(r.events[0].data, "x");
        assert_eq!(r.events[0].start, 3);
        // A second BOM is part of the first field name, which is then unknown.
        let r = parse(b"\xEF\xBB\xBF\xEF\xBB\xBFdata: x\n\n");
        assert!(r.events.is_empty());
        assert_eq!(r.ignored_fields.get("\u{feff}data"), Some(&1));
        assert_eq!(r.empty_blocks, 1);
    }

    #[test]
    fn comments_unknown_fields_and_empty_blocks_dispatch_nothing() {
        let r = parse(b": keep-alive\n\n:\nfoo: bar\nevent: lonely\n\ndata: real\n: note\n\n");
        assert_eq!(r.events.len(), 1);
        assert_eq!(r.events[0].data, "real");
        assert_eq!(r.events[0].comments, vec![" note".to_string()]);
        assert_eq!(r.events[0].event, "message", "the event type of an empty block does not carry over");
        assert_eq!(r.comment_count, 3);
        assert_eq!(r.empty_blocks, 2);
        assert_eq!(r.ignored_fields.get("foo"), Some(&1));
    }

    #[test]
    fn ids_persist_across_events_reset_when_empty_and_reject_nul() {
        let r = parse(b"id: 1\ndata: a\n\ndata: b\n\nid\ndata: c\n\nid: x\0y\ndata: d\n\nid: 7\n\n");
        let ids: Vec<&str> = r.events.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["1", "1", "", ""]);
        assert!(r.events[0].id_in_block);
        assert!(!r.events[1].id_in_block);
        assert!(r.events[2].id_in_block);
        assert!(!r.events[3].id_in_block);
        assert_eq!(r.ignored_ids_with_nul, 1);
        // The id-only block dispatches nothing but still commits the last event ID.
        assert_eq!(r.last_event_id, "7");
        assert_eq!(r.empty_blocks, 1);
    }

    #[test]
    fn retry_needs_ascii_digits_only() {
        let r = parse(b"retry: 2500\ndata: a\n\nretry: 1e3\ndata: b\n\nretry: -1\nretry:  10\nretry:\ndata: c\n\n");
        assert_eq!(r.events[0].retry_ms, Some(2500));
        assert_eq!(r.events[1].retry_ms, None);
        assert_eq!(r.events[2].retry_ms, None, "a second leading space is not a digit");
        assert_eq!(r.invalid_retry, 4);
        assert_eq!(r.reconnection_time_ms, Some(2500));
        let r = parse(b"retry: 99999999999999999999999\n\n");
        assert_eq!(r.reconnection_time_ms, Some(u64::MAX));
    }

    #[test]
    fn an_unterminated_final_event_is_discarded() {
        let r = parse(b"data: done\n\ndata: half\n");
        assert_eq!(r.events.len(), 1);
        let tail = r.discarded_tail.unwrap();
        assert_eq!(tail, DiscardedTail { start: 12, length: 11, had_data: true, partial_line: false });

        // A final line without a line ending is never interpreted, not even its id.
        let r = parse(b"id: 1\ndata: a\n\nid: 2\ndata: b");
        assert_eq!(r.events.len(), 1);
        assert_eq!(r.last_event_id, "1");
        assert!(r.discarded_tail.unwrap().partial_line);

        // An id seen in a block that never completed does not become the last event ID.
        let r = parse(b"id: 1\ndata: a\n\nid: 2\n");
        assert_eq!(r.last_event_id, "1");
        assert!(!r.discarded_tail.unwrap().had_data);
        assert!(parse(b"").events.is_empty());
    }

    #[test]
    fn invalid_utf8_is_replaced_and_offsets_stay_raw() {
        let r = parse(b"data: caf\xc3\xa9 \xff\n\n");
        assert!(r.invalid_utf8);
        assert_eq!(r.events[0].data, "café \u{fffd}");
        assert_eq!(r.events[0].end, 15);
    }

    #[test]
    fn limits_stop_the_parse_and_say_so() {
        let mut body = Vec::new();
        for i in 0..50 {
            body.extend_from_slice(format!("data: {i}\n\n").as_bytes());
        }
        let r = parse_event_stream(&body, &SseLimits { max_events: 10, ..SseLimits::default() });
        assert_eq!(r.events.len(), 10);
        assert!(r.truncated);
        let r = parse_event_stream(&body, &SseLimits { max_bytes: 18, ..SseLimits::default() });
        assert_eq!(r.events.len(), 2);
        assert!(r.truncated);
        let mut comments = Vec::new();
        for _ in 0..40 {
            comments.extend_from_slice(b":c\n");
        }
        comments.extend_from_slice(b"data: x\n\n");
        let r = parse(&comments);
        assert_eq!(r.events[0].comments.len(), 16);
        assert_eq!(r.comment_count, 40);
    }

    #[test]
    fn a_chunked_response_is_decoded_before_interpretation() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n8\r\ndata: a\n\r\n9\r\n\ndata: b\n\r\n1\r\n\n\r\n0\r\n\r\n";
        let r = parse_response_event_stream(raw, &SseLimits::default());
        assert!(r.is_event_stream);
        assert_eq!(r.status_code, Some(200));
        let data: Vec<&str> = r.report.events.iter().map(|e| e.data.as_str()).collect();
        assert_eq!(data, ["a", "b"]);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);

        let r = parse_response_event_stream(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\ndata: x\n\ndata: y\n", &SseLimits::default());
        assert!(!r.is_event_stream);
        assert_eq!(r.report.events.len(), 1);
        assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
    }
}
