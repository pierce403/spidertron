use serde::{Deserialize, Serialize};
use thiserror::Error;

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

#[cfg(test)]
mod tests {
    use super::*;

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
}
