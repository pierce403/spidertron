use spidertron_core::http::{
    content_length_value, decode_chunked_body_detailed, find_header_end, has_chunked_encoding,
    parse_raw_request, parse_raw_response, RawHeader,
};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const DEFAULT_MAX_HEADER_BYTES: usize = 512 * 1024;
pub const DEFAULT_MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_MAX_INTERIM_RESPONSES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireReadLimits {
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
    pub max_interim_responses: usize,
}

impl Default for WireReadLimits {
    fn default() -> Self {
        Self {
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_interim_responses: DEFAULT_MAX_INTERIM_RESPONSES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireCompleteness {
    Complete,
    TruncatedLimit {
        limit_bytes: usize,
        declared_bytes: Option<usize>,
    },
    IncompleteEof {
        expected_bytes: Option<usize>,
        received_bytes: usize,
    },
    MalformedFraming {
        reason: String,
    },
}

impl WireCompleteness {
    pub fn is_complete(&self) -> bool {
        matches!(self, WireCompleteness::Complete)
    }

    pub fn is_truncated(&self) -> bool {
        matches!(self, WireCompleteness::TruncatedLimit { .. })
    }

    pub fn attempt_state(&self) -> &'static str {
        match self {
            WireCompleteness::Complete => "completed",
            WireCompleteness::TruncatedLimit { .. } => "truncated",
            WireCompleteness::IncompleteEof { .. } => "incomplete",
            WireCompleteness::MalformedFraming { .. } => "failed",
        }
    }

    pub fn failure_stage(&self) -> &'static str {
        match self {
            WireCompleteness::Complete => "",
            WireCompleteness::TruncatedLimit { .. } => "limit",
            WireCompleteness::IncompleteEof { .. } => "eof",
            WireCompleteness::MalformedFraming { .. } => "framing",
        }
    }

    pub fn describe(&self) -> String {
        match self {
            WireCompleteness::Complete => String::new(),
            WireCompleteness::TruncatedLimit {
                limit_bytes,
                declared_bytes: Some(decl),
            } => format!("message truncated at limit {limit_bytes} bytes (declared {decl} bytes)"),
            WireCompleteness::TruncatedLimit {
                limit_bytes,
                declared_bytes: None,
            } => format!("message truncated at limit {limit_bytes} bytes"),
            WireCompleteness::IncompleteEof {
                expected_bytes: Some(exp),
                received_bytes,
            } => format!(
                "premature EOF: received {received_bytes} of {exp} expected bytes"
            ),
            WireCompleteness::IncompleteEof {
                expected_bytes: None,
                received_bytes,
            } => format!("premature EOF after {received_bytes} bytes before message completed"),
            WireCompleteness::MalformedFraming { reason } => {
                format!("malformed HTTP framing: {reason}")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireMessageRead {
    pub raw: Vec<u8>,
    pub interim_raw: Vec<Vec<u8>>,
    pub trailers: Vec<RawHeader>,
    pub completeness: WireCompleteness,
}

/// Read one raw HTTP/1.1 request with explicit completeness, truncation, and framing metadata.
/// Returns `Ok(None)` strictly on clean EOF before any bytes arrive.
pub async fn read_raw_http_request_detailed<R: AsyncRead + Unpin>(
    reader: &mut R,
    leftover: &mut Vec<u8>,
    limits: WireReadLimits,
) -> std::io::Result<Option<WireMessageRead>> {
    let body_offset = loop {
        if let Some((_, offset, _)) = find_header_end(leftover) {
            break offset;
        }
        if leftover.len() > limits.max_header_bytes {
            let captured: Vec<u8> = leftover
                .drain(..leftover.len().min(limits.max_header_bytes))
                .collect();
            leftover.clear();
            return Ok(Some(WireMessageRead {
                raw: captured,
                interim_raw: Vec::new(),
                trailers: Vec::new(),
                completeness: WireCompleteness::TruncatedLimit {
                    limit_bytes: limits.max_header_bytes,
                    declared_bytes: None,
                },
            }));
        }
        let mut tmp = [0u8; 8192];
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            if leftover.is_empty() {
                return Ok(None);
            }
            let partial = std::mem::take(leftover);
            let received = partial.len();
            return Ok(Some(WireMessageRead {
                raw: partial,
                interim_raw: Vec::new(),
                trailers: Vec::new(),
                completeness: WireCompleteness::IncompleteEof {
                    expected_bytes: None,
                    received_bytes: received,
                },
            }));
        }
        leftover.extend_from_slice(&tmp[..n]);
    };

    let parsed = match parse_raw_request(&leftover[..body_offset]) {
        Ok(p) => p,
        Err(e) => {
            let captured = std::mem::take(leftover);
            return Ok(Some(WireMessageRead {
                raw: captured,
                interim_raw: Vec::new(),
                trailers: Vec::new(),
                completeness: WireCompleteness::MalformedFraming {
                    reason: e.to_string(),
                },
            }));
        }
    };

    let (total_len, completeness) = if has_chunked_encoding(&parsed.headers) {
        read_chunked_end_detailed(reader, leftover, body_offset, limits.max_body_bytes).await?
    } else if let Some(cl) = content_length_value(&parsed.headers) {
        if cl > limits.max_body_bytes {
            let needed = body_offset.saturating_add(limits.max_body_bytes);
            read_until_len(reader, leftover, needed).await?;
            let take = needed.min(leftover.len());
            (
                take,
                WireCompleteness::TruncatedLimit {
                    limit_bytes: limits.max_body_bytes,
                    declared_bytes: Some(cl),
                },
            )
        } else {
            let needed = body_offset.saturating_add(cl);
            read_until_len(reader, leftover, needed).await?;
            if leftover.len() < needed {
                let got_body = leftover.len().saturating_sub(body_offset);
                (
                    leftover.len(),
                    WireCompleteness::IncompleteEof {
                        expected_bytes: Some(cl),
                        received_bytes: got_body,
                    },
                )
            } else {
                (needed, WireCompleteness::Complete)
            }
        }
    } else {
        (body_offset, WireCompleteness::Complete)
    };

    let msg: Vec<u8> = leftover.drain(..total_len).collect();
    let trailers = if has_chunked_encoding(&parsed.headers) && body_offset <= msg.len() {
        decode_chunked_body_detailed(&msg[body_offset..])
            .map(|d| d.trailers)
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    Ok(Some(WireMessageRead {
        raw: msg,
        interim_raw: Vec::new(),
        trailers,
        completeness,
    }))
}

/// Read one complete raw HTTP/1.1 request from `reader`, preserving exact wire bytes.
/// Returns `Ok(None)` on clean EOF before any bytes arrive.
pub async fn read_raw_http_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    leftover: &mut Vec<u8>,
) -> std::io::Result<Option<Vec<u8>>> {
    let Some(res) =
        read_raw_http_request_detailed(reader, leftover, WireReadLimits::default()).await?
    else {
        return Ok(None);
    };
    Ok(Some(res.raw))
}

/// Read one raw HTTP/1.1 response from `reader` with explicit interim-response capture
/// (`100 Continue`, `102 Processing`, `103 Early Hints`), trailer capture, and
/// truncation/incomplete/malformed-framing reporting.
pub async fn read_raw_http_response_detailed<R: AsyncRead + Unpin>(
    reader: &mut R,
    leftover: &mut Vec<u8>,
    request_method: &str,
    limits: WireReadLimits,
) -> std::io::Result<WireMessageRead> {
    let mut interim_raw: Vec<Vec<u8>> = Vec::new();

    loop {
        let body_offset = loop {
            if let Some((_, offset, _)) = find_header_end(leftover) {
                break offset;
            }
            if leftover.len() > limits.max_header_bytes {
                let captured: Vec<u8> = leftover
                    .drain(..leftover.len().min(limits.max_header_bytes))
                    .collect();
                leftover.clear();
                return Ok(WireMessageRead {
                    raw: captured,
                    interim_raw,
                    trailers: Vec::new(),
                    completeness: WireCompleteness::TruncatedLimit {
                        limit_bytes: limits.max_header_bytes,
                        declared_bytes: None,
                    },
                });
            }
            let mut tmp = [0u8; 8192];
            let n = reader.read(&mut tmp).await?;
            if n == 0 {
                let partial = std::mem::take(leftover);
                let received = partial.len();
                return Ok(WireMessageRead {
                    raw: partial,
                    interim_raw,
                    trailers: Vec::new(),
                    completeness: WireCompleteness::IncompleteEof {
                        expected_bytes: None,
                        received_bytes: received,
                    },
                });
            }
            leftover.extend_from_slice(&tmp[..n]);
        };

        let parsed = match parse_raw_response(&leftover[..body_offset]) {
            Ok(p) => p,
            Err(e) => {
                let captured = std::mem::take(leftover);
                return Ok(WireMessageRead {
                    raw: captured,
                    interim_raw,
                    trailers: Vec::new(),
                    completeness: WireCompleteness::MalformedFraming {
                        reason: e.to_string(),
                    },
                });
            }
        };

        // Interim 1xx responses (other than 101 Switching Protocols) precede a final response.
        if (100..200).contains(&parsed.status_code) && parsed.status_code != 101 {
            let interim: Vec<u8> = leftover.drain(..body_offset).collect();
            interim_raw.push(interim);
            if interim_raw.len() >= limits.max_interim_responses {
                return Ok(WireMessageRead {
                    raw: Vec::new(),
                    interim_raw,
                    trailers: Vec::new(),
                    completeness: WireCompleteness::MalformedFraming {
                        reason: format!(
                            "exceeded maximum interim 1xx responses ({})",
                            limits.max_interim_responses
                        ),
                    },
                });
            }
            continue;
        }

        let no_body = request_method.eq_ignore_ascii_case("HEAD")
            || (request_method.eq_ignore_ascii_case("CONNECT")
                && (200..300).contains(&parsed.status_code))
            || parsed.status_code == 101
            || parsed.status_code == 204
            || parsed.status_code == 304;

        let (total_len, completeness) = if no_body {
            (body_offset, WireCompleteness::Complete)
        } else if has_chunked_encoding(&parsed.headers) {
            read_chunked_end_detailed(reader, leftover, body_offset, limits.max_body_bytes).await?
        } else if let Some(cl) = content_length_value(&parsed.headers) {
            if cl > limits.max_body_bytes {
                let needed = body_offset.saturating_add(limits.max_body_bytes);
                read_until_len(reader, leftover, needed).await?;
                let take = needed.min(leftover.len());
                (
                    take,
                    WireCompleteness::TruncatedLimit {
                        limit_bytes: limits.max_body_bytes,
                        declared_bytes: Some(cl),
                    },
                )
            } else {
                let needed = body_offset.saturating_add(cl);
                read_until_len(reader, leftover, needed).await?;
                if leftover.len() < needed {
                    let got_body = leftover.len().saturating_sub(body_offset);
                    (
                        leftover.len(),
                        WireCompleteness::IncompleteEof {
                            expected_bytes: Some(cl),
                            received_bytes: got_body,
                        },
                    )
                } else {
                    (needed, WireCompleteness::Complete)
                }
            }
        } else {
            // Close-delimited body (HTTP/1.0 or Connection: close without Content-Length).
            // Read up to max_body_bytes + 1 to distinguish exact-fit EOF from truncation.
            let max_total = body_offset.saturating_add(limits.max_body_bytes);
            let mut tmp = [0u8; 8192];
            while leftover.len() <= max_total {
                let n = reader.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                leftover.extend_from_slice(&tmp[..n]);
            }
            if leftover.len() > max_total {
                leftover.truncate(max_total);
                (
                    max_total,
                    WireCompleteness::TruncatedLimit {
                        limit_bytes: limits.max_body_bytes,
                        declared_bytes: None,
                    },
                )
            } else {
                (leftover.len(), WireCompleteness::Complete)
            }
        };

        let raw: Vec<u8> = leftover.drain(..total_len).collect();
        let trailers = if has_chunked_encoding(&parsed.headers) && body_offset <= raw.len() {
            decode_chunked_body_detailed(&raw[body_offset..])
                .map(|d| d.trailers)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        return Ok(WireMessageRead {
            raw,
            interim_raw,
            trailers,
            completeness,
        });
    }
}

/// Read one complete raw HTTP/1.1 response from `reader`, preserving exact wire bytes.
/// `request_method` is used to recognize zero-body responses (e.g., `HEAD`).
pub async fn read_raw_http_response<R: AsyncRead + Unpin>(
    reader: &mut R,
    leftover: &mut Vec<u8>,
    request_method: &str,
) -> std::io::Result<Vec<u8>> {
    let res = read_raw_http_response_detailed(
        reader,
        leftover,
        request_method,
        WireReadLimits::default(),
    )
    .await?;
    Ok(res.raw)
}

async fn read_until_len<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    target_len: usize,
) -> std::io::Result<()> {
    let mut tmp = [0u8; 8192];
    while buf.len() < target_len {
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(())
}

/// Advance through HTTP/1.1 chunked framing without modifying a single byte in `buf`.
/// Reports explicit `TruncatedLimit`, `IncompleteEof`, or `MalformedFraming` instead of
/// silently returning partial or misparsed data as complete.
async fn read_chunked_end_detailed<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    body_offset: usize,
    max_body_bytes: usize,
) -> std::io::Result<(usize, WireCompleteness)> {
    let mut pos = body_offset;
    let mut tmp = [0u8; 8192];
    let max_total = body_offset.saturating_add(max_body_bytes);

    loop {
        // Ensure we have the chunk-size line ending in \r\n
        let line_end = loop {
            if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if buf.len() > max_total {
                let take = max_total.min(buf.len());
                return Ok((
                    take,
                    WireCompleteness::TruncatedLimit {
                        limit_bytes: max_body_bytes,
                        declared_bytes: None,
                    },
                ));
            }
            let n = reader.read(&mut tmp).await?;
            if n == 0 {
                return Ok((
                    buf.len(),
                    WireCompleteness::IncompleteEof {
                        expected_bytes: None,
                        received_bytes: buf.len().saturating_sub(body_offset),
                    },
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = String::from_utf8_lossy(&buf[pos..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = match usize::from_str_radix(size_hex, 16) {
            Ok(sz) if !size_hex.is_empty() => sz,
            _ => {
                return Ok((
                    buf.len(),
                    WireCompleteness::MalformedFraming {
                        reason: format!("invalid chunk size `{size_hex}`"),
                    },
                ));
            }
        };
        pos = line_end + 2;

        if chunk_size == 0 {
            // Read optional trailer headers until terminating \r\n (or \r\n\r\n after trailers)
            loop {
                if buf[pos..].starts_with(b"\r\n") {
                    return Ok((pos + 2, WireCompleteness::Complete));
                }
                if let Some(rel) = buf[pos..].windows(4).position(|w| w == b"\r\n\r\n") {
                    return Ok((pos + rel + 4, WireCompleteness::Complete));
                }
                if buf.len() > max_total {
                    let take = max_total.min(buf.len());
                    return Ok((
                        take,
                        WireCompleteness::TruncatedLimit {
                            limit_bytes: max_body_bytes,
                            declared_bytes: None,
                        },
                    ));
                }
                let n = reader.read(&mut tmp).await?;
                if n == 0 {
                    return Ok((
                        buf.len(),
                        WireCompleteness::IncompleteEof {
                            expected_bytes: None,
                            received_bytes: buf.len().saturating_sub(body_offset),
                        },
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
        }

        // Read chunk payload + trailing \r\n
        let next_pos = pos.saturating_add(chunk_size).saturating_add(2);
        if next_pos > max_total {
            read_until_len(reader, buf, max_total).await?;
            let take = max_total.min(buf.len());
            return Ok((
                take,
                WireCompleteness::TruncatedLimit {
                    limit_bytes: max_body_bytes,
                    declared_bytes: None,
                },
            ));
        }
        read_until_len(reader, buf, next_pos).await?;
        if buf.len() < next_pos {
            return Ok((
                buf.len(),
                WireCompleteness::IncompleteEof {
                    expected_bytes: Some(next_pos.saturating_sub(body_offset)),
                    received_bytes: buf.len().saturating_sub(body_offset),
                },
            ));
        }
        if &buf[pos + chunk_size..next_pos] != b"\r\n" {
            return Ok((
                buf.len(),
                WireCompleteness::MalformedFraming {
                    reason: "chunk payload not terminated by CRLF".into(),
                },
            ));
        }
        pos = next_pos;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn captures_interim_100_and_103_then_final_response() {
        let wire = b"HTTP/1.1 100 Continue\r\n\r\n\
HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\n\
HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
        let mut cursor = Cursor::new(wire.as_slice());
        let mut leftover = Vec::new();
        let res = read_raw_http_response_detailed(
            &mut cursor,
            &mut leftover,
            "POST",
            WireReadLimits::default(),
        )
        .await
        .unwrap();

        assert_eq!(res.completeness, WireCompleteness::Complete);
        assert_eq!(res.interim_raw.len(), 2);
        assert_eq!(res.interim_raw[0], b"HTTP/1.1 100 Continue\r\n\r\n");
        assert!(res.interim_raw[1].starts_with(b"HTTP/1.1 103 Early Hints\r\n"));
        assert_eq!(res.raw, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone");
    }

    #[tokio::test]
    async fn reads_chunked_trailers_and_flags_malformed_or_truncated_chunked() {
        let ok_wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Digest: sha256=abc\r\n\r\n";
        let mut cur = Cursor::new(ok_wire.as_slice());
        let mut leftover = Vec::new();
        let res = read_raw_http_response_detailed(
            &mut cur,
            &mut leftover,
            "GET",
            WireReadLimits::default(),
        )
        .await
        .unwrap();
        assert_eq!(res.completeness, WireCompleteness::Complete);
        assert_eq!(res.raw, ok_wire);
        assert_eq!(res.trailers.len(), 1);
        assert_eq!(res.trailers[0].name, "X-Digest");

        // Malformed chunk hex size must NOT silently pass as Complete
        let bad_wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\nbad\r\n";
        let mut cur2 = Cursor::new(bad_wire.as_slice());
        let mut lo2 = Vec::new();
        let res2 = read_raw_http_response_detailed(
            &mut cur2,
            &mut lo2,
            "GET",
            WireReadLimits::default(),
        )
        .await
        .unwrap();
        assert!(matches!(res2.completeness, WireCompleteness::MalformedFraming { .. }));
        assert_eq!(res2.raw, bad_wire);

        // Premature EOF mid-chunk must flag IncompleteEof while preserving partial bytes
        let eof_wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel";
        let mut cur3 = Cursor::new(eof_wire.as_slice());
        let mut lo3 = Vec::new();
        let res3 = read_raw_http_response_detailed(
            &mut cur3,
            &mut lo3,
            "GET",
            WireReadLimits::default(),
        )
        .await
        .unwrap();
        assert!(matches!(res3.completeness, WireCompleteness::IncompleteEof { .. }));
        assert_eq!(res3.raw, eof_wire);
    }

    #[tokio::test]
    async fn flags_body_limit_truncation_and_content_length_eof() {
        let big_wire = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789abcdefghijklmnopqrstuvwxyz";
        let mut cur = Cursor::new(big_wire.as_slice());
        let mut lo = Vec::new();
        let limits = WireReadLimits {
            max_header_bytes: 4096,
            max_body_bytes: 16,
            max_interim_responses: 4,
        };
        let res = read_raw_http_response_detailed(&mut cur, &mut lo, "GET", limits)
            .await
            .unwrap();
        assert_eq!(
            res.completeness,
            WireCompleteness::TruncatedLimit {
                limit_bytes: 16,
                declared_bytes: Some(100),
            }
        );
        assert!(res.raw.ends_with(b"0123456789abcdef"));

        // Premature EOF with Content-Length under limit
        let short_wire = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nonly10byte";
        let mut cur2 = Cursor::new(short_wire.as_slice());
        let mut lo2 = Vec::new();
        let res2 = read_raw_http_response_detailed(
            &mut cur2,
            &mut lo2,
            "GET",
            WireReadLimits::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            res2.completeness,
            WireCompleteness::IncompleteEof {
                expected_bytes: Some(20),
                received_bytes: 10,
            }
        );
        assert_eq!(res2.raw, short_wire);
    }
}
