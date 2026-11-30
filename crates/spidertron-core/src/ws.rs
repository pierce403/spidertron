use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};
use std::io::Read;
use thiserror::Error;

pub const DEFAULT_MAX_WS_DECOMPRESSED_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_WS_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum WsError {
    #[error("incomplete websocket frame")]
    Incomplete,
    #[error("invalid websocket frame: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WsDirection {
    ClientToServer,
    ServerToClient,
}

impl WsDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            WsDirection::ClientToServer => "client_to_server",
            WsDirection::ServerToClient => "server_to_client",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "server_to_client" => WsDirection::ServerToClient,
            _ => WsDirection::ClientToServer,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub rsv: u8,
    pub opcode: u8,
    pub masked: bool,
    pub masking_key: Option<[u8; 4]>,
    pub payload: Vec<u8>,
}

impl WsFrame {
    pub fn opcode_name(&self) -> &'static str {
        match self.opcode {
            0x0 => "continuation",
            0x1 => "text",
            0x2 => "binary",
            0x8 => "close",
            0x9 => "ping",
            0xA => "pong",
            _ => "other",
        }
    }

    pub fn payload_text(&self) -> Option<String> {
        if self.opcode == 0x1 {
            Some(String::from_utf8_lossy(&self.payload).to_string())
        } else {
            None
        }
    }

    /// Encode frame back into exact RFC 6455 wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.payload.len() + 14);
        let b0 = (if self.fin { 0x80 } else { 0 }) | ((self.rsv & 0x07) << 4) | (self.opcode & 0x0F);
        out.push(b0);

        let mask_bit = if self.masked { 0x80 } else { 0 };
        let len = self.payload.len();
        if len < 126 {
            out.push(mask_bit | (len as u8));
        } else if len <= u16::MAX as usize {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }

        if self.masked {
            let key = self.masking_key.unwrap_or([0x12, 0x34, 0x56, 0x78]);
            out.extend_from_slice(&key);
            for (i, byte) in self.payload.iter().enumerate() {
                out.push(byte ^ key[i % 4]);
            }
        } else {
            out.extend_from_slice(&self.payload);
        }
        out
    }

    /// Try to decode one complete RFC 6455 frame from `buf`, returning `(frame, bytes_consumed)`.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), WsError> {
        if buf.len() < 2 {
            return Err(WsError::Incomplete);
        }
        let b0 = buf[0];
        let b1 = buf[1];
        let fin = (b0 & 0x80) != 0;
        let rsv = (b0 >> 4) & 0x07;
        let opcode = b0 & 0x0F;
        let masked = (b1 & 0x80) != 0;
        let mut pos = 2usize;

        let payload_len: usize = match b1 & 0x7F {
            n @ 0..=125 => n as usize,
            126 => {
                if buf.len() < pos + 2 {
                    return Err(WsError::Incomplete);
                }
                let len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
                pos += 2;
                len
            }
            127 => {
                if buf.len() < pos + 8 {
                    return Err(WsError::Incomplete);
                }
                let raw_len = u64::from_be_bytes([
                    buf[pos],
                    buf[pos + 1],
                    buf[pos + 2],
                    buf[pos + 3],
                    buf[pos + 4],
                    buf[pos + 5],
                    buf[pos + 6],
                    buf[pos + 7],
                ]);
                pos += 8;
                usize::try_from(raw_len)
                    .map_err(|_| WsError::Invalid("payload length overflows usize".into()))?
            }
            _ => unreachable!(),
        };

        let masking_key = if masked {
            if buf.len() < pos + 4 {
                return Err(WsError::Incomplete);
            }
            let key = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
            pos += 4;
            Some(key)
        } else {
            None
        };

        if buf.len() < pos + payload_len {
            return Err(WsError::Incomplete);
        }

        let mut payload = buf[pos..pos + payload_len].to_vec();
        if let Some(key) = masking_key {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= key[i % 4];
            }
        }

        Ok((
            WsFrame {
                fin,
                rsv,
                opcode,
                masked,
                masking_key,
                payload,
            },
            pos + payload_len,
        ))
    }
}

/// Input frame descriptor for RFC 6455 message reassembly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsFrameInput {
    pub frame_index: i64,
    pub direction: WsDirection,
    pub opcode: u8,
    pub fin: bool,
    #[serde(default)]
    pub rsv: u8,
    #[serde(default)]
    pub masked: bool,
    pub payload: Vec<u8>,
}

/// A reassembled RFC 6455 message (or control frame / diagnostic anomaly) derived from raw frames.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReassembledWsMessage {
    pub message_index: usize,
    pub direction: WsDirection,
    pub message_type: String,
    pub opcode: u8,
    pub frame_indices: Vec<i64>,
    pub fragmented: bool,
    pub compressed_rsv1: bool,
    pub complete: bool,
    pub payload_raw_len: usize,
    pub payload_base64: String,
    pub payload_text: Option<String>,
    pub close_code: Option<u16>,
    pub close_reason: Option<String>,
    pub diagnostics: Vec<String>,
}

/// Bounded RFC 7692 permessage-deflate decompression (appends 0x00 0x00 0xff 0xff tail).
pub fn decompress_ws_deflate_bounded(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut with_tail = Vec::with_capacity(raw.len() + 4);
    with_tail.extend_from_slice(raw);
    with_tail.extend_from_slice(&[0x00, 0x00, 0xff, 0xff]);
    let mut decoder = DeflateDecoder::new(&with_tail[..]);
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = decoder
            .read(&mut chunk)
            .map_err(|e| format!("permessage-deflate error: {e}"))?;
        if n == 0 {
            break;
        }
        if out.len() + n > max_bytes {
            return Err(format!(
                "permessage-deflate expanded beyond max limit ({max_bytes} bytes)"
            ));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

#[derive(Default)]
struct InProgressFragment {
    opcode: u8,
    rsv1: bool,
    frame_indices: Vec<i64>,
    payload: Vec<u8>,
    truncated: bool,
    diagnostics: Vec<String>,
}

fn finalize_data_message(
    msg_index: usize,
    direction: WsDirection,
    opcode: u8,
    rsv1: bool,
    frame_indices: Vec<i64>,
    raw_payload: Vec<u8>,
    complete: bool,
    mut diagnostics: Vec<String>,
    max_decompressed_bytes: usize,
) -> ReassembledWsMessage {
    let fragmented = frame_indices.len() > 1 || !complete;
    let final_payload = if rsv1 {
        match decompress_ws_deflate_bounded(&raw_payload, max_decompressed_bytes) {
            Ok(dec) => dec,
            Err(e) => {
                diagnostics.push(e);
                raw_payload
            }
        }
    } else {
        raw_payload
    };

    let (message_type, payload_text) = match opcode {
        0x1 => match String::from_utf8(final_payload.clone()) {
            Ok(s) => ("text".to_string(), Some(s)),
            Err(_) => {
                diagnostics.push("text message contains invalid UTF-8 bytes".into());
                (
                    "text".to_string(),
                    Some(String::from_utf8_lossy(&final_payload).to_string()),
                )
            }
        },
        0x2 => ("binary".to_string(), None),
        other => {
            diagnostics.push(format!("non-standard data opcode 0x{other:x}"));
            ("other".to_string(), None)
        }
    };

    ReassembledWsMessage {
        message_index: msg_index,
        direction,
        message_type,
        opcode,
        frame_indices,
        fragmented,
        compressed_rsv1: rsv1,
        complete,
        payload_raw_len: final_payload.len(),
        payload_base64: STANDARD.encode(&final_payload),
        payload_text,
        close_code: None,
        close_reason: None,
        diagnostics,
    }
}

/// Reassemble RFC 6455 fragmented messages separately per direction without losing raw frames,
/// interleaved control frames (ping/pong/close), permessage-deflate payloads, or protocol anomalies.
pub fn reassemble_ws_messages(
    frames: &[WsFrameInput],
    max_message_bytes: usize,
    max_decompressed_bytes: usize,
) -> Vec<ReassembledWsMessage> {
    let mut out = Vec::new();
    let mut c2s: Option<InProgressFragment> = None;
    let mut s2c: Option<InProgressFragment> = None;

    for f in frames {
        let is_control = (f.opcode & 0x08) != 0;
        let rsv1 = (f.rsv & 0x04) != 0;
        let other_rsv = (f.rsv & 0x03) != 0;

        if is_control {
            let mut diagnostics = Vec::new();
            if !f.fin {
                diagnostics.push("RFC 6455 violation: control frame has FIN=0".into());
            }
            if f.payload.len() > 125 {
                diagnostics.push(format!(
                    "RFC 6455 violation: control frame payload length {} exceeds 125 bytes",
                    f.payload.len()
                ));
            }
            if other_rsv || rsv1 {
                diagnostics.push(format!("control frame has non-zero RSV bits (0x{:x})", f.rsv));
            }
            let (msg_type, close_code, close_reason, payload_text) = match f.opcode {
                0x8 => {
                    if f.payload.len() == 1 {
                        diagnostics.push("invalid 1-byte close frame payload".into());
                        ("close".into(), None, None, None)
                    } else if f.payload.len() >= 2 {
                        let code = u16::from_be_bytes([f.payload[0], f.payload[1]]);
                        let reason_bytes = &f.payload[2..];
                        let reason = match std::str::from_utf8(reason_bytes) {
                            Ok(s) => s.to_string(),
                            Err(_) => {
                                diagnostics.push("close reason contains invalid UTF-8".into());
                                String::from_utf8_lossy(reason_bytes).to_string()
                            }
                        };
                        ("close".into(), Some(code), Some(reason.clone()), Some(reason))
                    } else {
                        ("close".into(), None, Some(String::new()), None)
                    }
                }
                0x9 => (
                    "ping".into(),
                    None,
                    None,
                    std::str::from_utf8(&f.payload).ok().map(str::to_string),
                ),
                0xA => (
                    "pong".into(),
                    None,
                    None,
                    std::str::from_utf8(&f.payload).ok().map(str::to_string),
                ),
                other => {
                    diagnostics.push(format!("unknown control opcode 0x{other:x}"));
                    ("control_other".into(), None, None, None)
                }
            };
            let idx = out.len();
            out.push(ReassembledWsMessage {
                message_index: idx,
                direction: f.direction,
                message_type: msg_type,
                opcode: f.opcode,
                frame_indices: vec![f.frame_index],
                fragmented: !f.fin,
                compressed_rsv1: false,
                complete: f.fin,
                payload_raw_len: f.payload.len(),
                payload_base64: STANDARD.encode(&f.payload),
                payload_text,
                close_code,
                close_reason,
                diagnostics,
            });
            continue;
        }

        let slot = match f.direction {
            WsDirection::ClientToServer => &mut c2s,
            WsDirection::ServerToClient => &mut s2c,
        };

        if f.opcode == 0x0 {
            // Continuation frame
            if let Some(mut frag) = slot.take() {
                if rsv1 || other_rsv {
                    frag.diagnostics.push(format!(
                        "continuation frame #{} has non-zero RSV bits (0x{:x})",
                        f.frame_index, f.rsv
                    ));
                }
                frag.frame_indices.push(f.frame_index);
                if frag.payload.len() + f.payload.len() <= max_message_bytes {
                    frag.payload.extend_from_slice(&f.payload);
                } else {
                    if !frag.truncated {
                        frag.diagnostics.push(format!(
                            "reassembled message truncated at max_message_bytes={max_message_bytes}"
                        ));
                        frag.truncated = true;
                    }
                    let remain = max_message_bytes.saturating_sub(frag.payload.len());
                    frag.payload.extend_from_slice(&f.payload[..remain]);
                }
                if f.fin {
                    let idx = out.len();
                    out.push(finalize_data_message(
                        idx,
                        f.direction,
                        frag.opcode,
                        frag.rsv1,
                        frag.frame_indices,
                        frag.payload,
                        true,
                        frag.diagnostics,
                        max_decompressed_bytes,
                    ));
                } else {
                    *slot = Some(frag);
                }
            } else {
                // Unexpected continuation frame with no active fragmented message
                let idx = out.len();
                out.push(ReassembledWsMessage {
                    message_index: idx,
                    direction: f.direction,
                    message_type: "invalid_continuation".into(),
                    opcode: 0x0,
                    frame_indices: vec![f.frame_index],
                    fragmented: true,
                    compressed_rsv1: rsv1,
                    complete: false,
                    payload_raw_len: f.payload.len(),
                    payload_base64: STANDARD.encode(&f.payload),
                    payload_text: std::str::from_utf8(&f.payload).ok().map(str::to_string),
                    close_code: None,
                    close_reason: None,
                    diagnostics: vec![
                        "RFC 6455 violation: continuation frame received without an initiating fragment".into(),
                    ],
                });
            }
        } else {
            // New data frame (0x1 text, 0x2 binary, etc.)
            if let Some(mut dangling) = slot.take() {
                dangling.diagnostics.push(
                    "RFC 6455 violation: new data frame started before prior fragmented message finished".into(),
                );
                let idx = out.len();
                out.push(finalize_data_message(
                    idx,
                    f.direction,
                    dangling.opcode,
                    dangling.rsv1,
                    dangling.frame_indices,
                    dangling.payload,
                    false,
                    dangling.diagnostics,
                    max_decompressed_bytes,
                ));
            }
            let mut diagnostics = Vec::new();
            if other_rsv {
                diagnostics.push(format!("data frame has non-zero RSV2/RSV3 bits (0x{:x})", f.rsv));
            }
            let mut payload = Vec::new();
            let mut truncated = false;
            if f.payload.len() <= max_message_bytes {
                payload.extend_from_slice(&f.payload);
            } else {
                payload.extend_from_slice(&f.payload[..max_message_bytes]);
                truncated = true;
                diagnostics.push(format!(
                    "message payload truncated at max_message_bytes={max_message_bytes}"
                ));
            }
            if f.fin {
                let idx = out.len();
                out.push(finalize_data_message(
                    idx,
                    f.direction,
                    f.opcode,
                    rsv1,
                    vec![f.frame_index],
                    payload,
                    true,
                    diagnostics,
                    max_decompressed_bytes,
                ));
            } else {
                *slot = Some(InProgressFragment {
                    opcode: f.opcode,
                    rsv1,
                    frame_indices: vec![f.frame_index],
                    payload,
                    truncated,
                    diagnostics,
                });
            }
        }
    }

    // Flush any incomplete trailing fragmented messages with explicit diagnostics
    for (dir, slot) in [
        (WsDirection::ClientToServer, c2s),
        (WsDirection::ServerToClient, s2c),
    ] {
        if let Some(mut dangling) = slot {
            dangling.diagnostics.push("incomplete fragmented message (no final FIN=1 frame)".into());
            let idx = out.len();
            out.push(finalize_data_message(
                idx,
                dir,
                dangling.opcode,
                dangling.rsv1,
                dangling.frame_indices,
                dangling.payload,
                false,
                dangling.diagnostics,
                max_decompressed_bytes,
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn roundtrip_masked_and_unmasked_frames() {
        let masked = WsFrame {
            fin: true,
            rsv: 0,
            opcode: 0x1,
            masked: true,
            masking_key: Some([0xde, 0xad, 0xbe, 0xef]),
            payload: b"hello spidertron ws".to_vec(),
        };
        let wire = masked.encode();
        let (decoded, consumed) = WsFrame::decode(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(decoded, masked);
        assert_eq!(decoded.payload_text().as_deref(), Some("hello spidertron ws"));

        let binary = WsFrame {
            fin: true,
            rsv: 0,
            opcode: 0x2,
            masked: false,
            masking_key: None,
            payload: [0x00u8, 0xff, 0x42].repeat(40),
        };
        let wire2 = binary.encode();
        let (decoded2, consumed2) = WsFrame::decode(&wire2).unwrap();
        assert_eq!(consumed2, wire2.len());
        assert_eq!(decoded2, binary);
    }

    #[test]
    fn reassemble_fragments_interleaved_controls_deflate_and_invalid_frames() {
        // Compress a message using RFC 7692 permessage-deflate (raw deflate minus trailing 00 00 ff ff)
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"compressed hello websocket").unwrap();
        let mut comp = enc.finish().unwrap();
        if comp.ends_with(&[0x00, 0x00, 0xff, 0xff]) {
            comp.truncate(comp.len() - 4);
        }

        let frames = vec![
            // Fragmented text message across frames 0 and 2, with interleaved Ping on frame 1!
            WsFrameInput {
                frame_index: 0,
                direction: WsDirection::ClientToServer,
                opcode: 0x1,
                fin: false,
                rsv: 0,
                masked: true,
                payload: b"hello ".to_vec(),
            },
            WsFrameInput {
                frame_index: 1,
                direction: WsDirection::ClientToServer,
                opcode: 0x9, // ping
                fin: true,
                rsv: 0,
                masked: true,
                payload: b"hb".to_vec(),
            },
            WsFrameInput {
                frame_index: 2,
                direction: WsDirection::ClientToServer,
                opcode: 0x0, // continuation
                fin: true,
                rsv: 0,
                masked: true,
                payload: b"world".to_vec(),
            },
            // Compressed server text frame (RSV1 = 0x4)
            WsFrameInput {
                frame_index: 3,
                direction: WsDirection::ServerToClient,
                opcode: 0x1,
                fin: true,
                rsv: 0x4,
                masked: false,
                payload: comp,
            },
            // Invalid orphan continuation frame
            WsFrameInput {
                frame_index: 4,
                direction: WsDirection::ServerToClient,
                opcode: 0x0,
                fin: true,
                rsv: 0,
                masked: false,
                payload: b"orphan".to_vec(),
            },
            // Close frame with 1000 normal closure + reason
            WsFrameInput {
                frame_index: 5,
                direction: WsDirection::ServerToClient,
                opcode: 0x8,
                fin: true,
                rsv: 0,
                masked: false,
                payload: [1000u16.to_be_bytes().as_slice(), b"bye".as_slice()].concat(),
            },
        ];

        let msgs = reassemble_ws_messages(
            &frames,
            DEFAULT_MAX_WS_MESSAGE_BYTES,
            DEFAULT_MAX_WS_DECOMPRESSED_BYTES,
        );
        assert_eq!(msgs.len(), 5);

        // Interleaved ping appeared first because fragment finished on frame 2
        assert_eq!(msgs[0].message_type, "ping");
        assert_eq!(msgs[0].payload_text.as_deref(), Some("hb"));

        assert_eq!(msgs[1].message_type, "text");
        assert!(msgs[1].fragmented);
        assert!(msgs[1].complete);
        assert_eq!(msgs[1].frame_indices, vec![0, 2]);
        assert_eq!(msgs[1].payload_text.as_deref(), Some("hello world"));

        assert_eq!(msgs[2].message_type, "text");
        assert!(msgs[2].compressed_rsv1);
        assert_eq!(
            msgs[2].payload_text.as_deref(),
            Some("compressed hello websocket")
        );

        assert_eq!(msgs[3].message_type, "invalid_continuation");
        assert!(!msgs[3].complete);
        assert!(!msgs[3].diagnostics.is_empty());

        assert_eq!(msgs[4].message_type, "close");
        assert_eq!(msgs[4].close_code, Some(1000));
        assert_eq!(msgs[4].close_reason.as_deref(), Some("bye"));

        // Bounded permessage-deflate rejects expansion past max_bytes
        let mut big = DeflateEncoder::new(Vec::new(), Compression::best());
        big.write_all(&vec![b'A'; 4096]).unwrap();
        let bomb = big.finish().unwrap();
        assert!(decompress_ws_deflate_bounded(&bomb, 256).is_err());
    }
}
