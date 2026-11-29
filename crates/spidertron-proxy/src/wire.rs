use spidertron_core::http::{
    content_length_value, find_header_end, has_chunked_encoding, parse_raw_request,
    parse_raw_response,
};
use tokio::io::{AsyncRead, AsyncReadExt};

const MAX_HEADER_BYTES: usize = 512 * 1024;
const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Read one complete raw HTTP/1.1 request from `reader`, preserving exact wire bytes.
/// Returns `Ok(None)` on clean EOF before any bytes arrive.
pub async fn read_raw_http_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    leftover: &mut Vec<u8>,
) -> std::io::Result<Option<Vec<u8>>> {
    let body_offset = loop {
        if let Some((_, offset, _)) = find_header_end(leftover) {
            break offset;
        }
        if leftover.len() > MAX_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request headers exceed limit",
            ));
        }
        let mut tmp = [0u8; 8192];
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            if leftover.is_empty() {
                return Ok(None);
            }
            return Ok(Some(std::mem::take(leftover)));
        }
        leftover.extend_from_slice(&tmp[..n]);
    };

    let parsed = parse_raw_request(&leftover[..body_offset]).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("parse req: {e}"))
    })?;

    let total_len = if has_chunked_encoding(&parsed.headers) {
        read_chunked_end(reader, leftover, body_offset).await?
    } else if let Some(cl) = content_length_value(&parsed.headers) {
        let clamped = cl.min(MAX_BODY_BYTES);
        let needed = body_offset + clamped;
        read_until_len(reader, leftover, needed).await?;
        needed.min(leftover.len())
    } else {
        body_offset
    };

    let msg = leftover.drain(..total_len).collect();
    Ok(Some(msg))
}

/// Read one complete raw HTTP/1.1 response from `reader`, preserving exact wire bytes.
/// `request_method` is used to recognize zero-body responses (e.g., `HEAD`).
pub async fn read_raw_http_response<R: AsyncRead + Unpin>(
    reader: &mut R,
    leftover: &mut Vec<u8>,
    request_method: &str,
) -> std::io::Result<Vec<u8>> {
    let body_offset = loop {
        if let Some((_, offset, _)) = find_header_end(leftover) {
            break offset;
        }
        if leftover.len() > MAX_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "response headers exceed limit",
            ));
        }
        let mut tmp = [0u8; 8192];
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            return Ok(std::mem::take(leftover));
        }
        leftover.extend_from_slice(&tmp[..n]);
    };

    let parsed = parse_raw_response(&leftover[..body_offset]).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("parse resp: {e}"))
    })?;

    let no_body = request_method.eq_ignore_ascii_case("HEAD")
        || (request_method.eq_ignore_ascii_case("CONNECT") && (200..300).contains(&parsed.status_code))
        || (100..200).contains(&parsed.status_code)
        || parsed.status_code == 204
        || parsed.status_code == 304;

    let total_len = if no_body {
        body_offset
    } else if has_chunked_encoding(&parsed.headers) {
        read_chunked_end(reader, leftover, body_offset).await?
    } else if let Some(cl) = content_length_value(&parsed.headers) {
        let clamped = cl.min(MAX_BODY_BYTES);
        let needed = body_offset + clamped;
        read_until_len(reader, leftover, needed).await?;
        needed.min(leftover.len())
    } else {
        // Close-delimited body (HTTP/1.0 or Connection: close without Content-Length)
        let mut tmp = [0u8; 8192];
        while leftover.len() < body_offset + MAX_BODY_BYTES {
            let n = reader.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            leftover.extend_from_slice(&tmp[..n]);
        }
        leftover.len()
    };

    Ok(leftover.drain(..total_len).collect())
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
/// Returns total message byte length up to and including the terminating CRLF.
async fn read_chunked_end<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    body_offset: usize,
) -> std::io::Result<usize> {
    let mut pos = body_offset;
    let mut tmp = [0u8; 8192];

    loop {
        // Ensure we have the chunk-size line ending in \r\n
        let line_end = loop {
            if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if buf.len() > body_offset + MAX_BODY_BYTES {
                return Ok(buf.len());
            }
            let n = reader.read(&mut tmp).await?;
            if n == 0 {
                return Ok(buf.len());
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = String::from_utf8_lossy(&buf[pos..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).unwrap_or(0);
        pos = line_end + 2;

        if chunk_size == 0 {
            // Read trailers until terminating \r\n
            loop {
                if buf[pos..].starts_with(b"\r\n") {
                    return Ok(pos + 2);
                }
                if let Some(rel) = buf[pos..].windows(4).position(|w| w == b"\r\n\r\n") {
                    return Ok(pos + rel + 4);
                }
                let n = reader.read(&mut tmp).await?;
                if n == 0 {
                    return Ok(buf.len());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
        }

        // Read chunk payload + trailing \r\n
        let next_pos = pos + chunk_size + 2;
        if next_pos > body_offset + MAX_BODY_BYTES {
            return Ok(buf.len());
        }
        read_until_len(reader, buf, next_pos).await?;
        if buf.len() < next_pos {
            return Ok(buf.len());
        }
        pos = next_pos;
    }
}
