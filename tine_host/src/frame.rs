//! §2.2 framed `eh-tine` wire protocol codec.
//!
//! Wire layout:
//! `<<FrameLen:32/big-unsigned, JsonLen:32/big-unsigned, JsonHeader:JsonLen/binary, RawPayload/binary>>`
//!
//! `FrameLen` is the byte length of `[JsonLen:4][JsonHeader][RawPayload]` following
//! the 4-byte `FrameLen` prefix (`FrameLen == 4 + JsonLen + RawPayload.len()`).
//! Bounds (`max_frame_bytes`, `max_chunk_bytes`, `max_json_depth`) are validated
//! before allocation or JSON parsing.

use std::fmt;
use std::io::{Read, Write};

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

/// Wire protocol identifier advertised in `welcome`.
pub const PROTOCOL_NAME: &str = "eh-tine";
/// Supported protocol version for `hello` / `welcome`.
pub const PROTOCOL_VERSION: u32 = 1;

/// Default maximum control frame body size (4 MiB).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum streamed chunk frame body size (1 MiB).
pub const DEFAULT_MAX_CHUNK_BYTES: usize = 1024 * 1024;
/// Default maximum JSON nesting depth checked before invoking `serde_json`.
pub const DEFAULT_MAX_JSON_DEPTH: usize = 64;

/// Configurable frame size and JSON depth bounds for [`FrameCodec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FrameLimits {
    pub max_frame_bytes: usize,
    pub max_chunk_bytes: usize,
    pub max_json_depth: usize,
}

impl Default for FrameLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_chunk_bytes: DEFAULT_MAX_CHUNK_BYTES,
            max_json_depth: DEFAULT_MAX_JSON_DEPTH,
        }
    }
}

/// Errors produced when reading, validating, or writing §2.2 wire frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    Io(String),
    UnexpectedEof,
    InvalidFrame(String),
    FrameTooLarge { len: usize, max: usize },
    JsonNestingExceeded { depth: usize, max: usize },
    InvalidJson(String),
    HandshakeFailed(String),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "frame I/O error: {msg}"),
            Self::UnexpectedEof => write!(f, "unexpected EOF while reading frame"),
            Self::InvalidFrame(msg) => write!(f, "invalid frame: {msg}"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "frame length {len} exceeds maximum {max} bytes")
            }
            Self::JsonNestingExceeded { depth, max } => {
                write!(f, "JSON nesting depth {depth} exceeds maximum {max}")
            }
            Self::InvalidJson(msg) => write!(f, "invalid JSON header: {msg}"),
            Self::HandshakeFailed(msg) => write!(f, "protocol handshake failed: {msg}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<std::io::Error> for FrameError {
    fn from(err: std::io::Error) -> Self {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            Self::UnexpectedEof
        } else {
            Self::Io(err.to_string())
        }
    }
}

/// Decoded §2.2 frame consisting of a parsed JSON object header and raw payload bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct RawFrame {
    pub header: JsonValue,
    pub payload: Vec<u8>,
}

impl RawFrame {
    pub fn new(header: JsonValue, payload: Vec<u8>) -> Self {
        Self { header, payload }
    }

    pub fn json(header: JsonValue) -> Self {
        Self {
            header,
            payload: Vec::new(),
        }
    }

    pub fn op(&self) -> Option<&str> {
        self.header.get("op").and_then(|v| v.as_str())
    }
}

/// Iteratively checks UTF-8 validity and JSON nesting depth on raw bytes without recursion,
/// rejecting deeply nested payloads (e.g., 10,000-deep `[` bombs) before `serde_json` parses.
pub fn check_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), FrameError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| FrameError::InvalidJson(format!("header is not valid UTF-8: {e}")))?;

    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;

    for byte in text.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }

        match byte {
            b'"' => {
                in_string = true;
            }
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(FrameError::JsonNestingExceeded {
                        depth,
                        max: max_depth,
                    });
                }
            }
            b'}' | b']' => {
                if depth == 0 {
                    return Err(FrameError::InvalidJson(
                        "unmatched closing JSON bracket or brace".into(),
                    ));
                }
                depth -= 1;
            }
            _ => {}
        }
    }

    Ok(())
}

/// Reader/writer for §2.2 length-prefixed JSON + binary payload frames.
#[derive(Debug, Clone, Copy, Default)]
pub struct FrameCodec {
    pub limits: FrameLimits,
}

impl FrameCodec {
    pub fn new(limits: FrameLimits) -> Self {
        Self { limits }
    }

    /// Reads one control frame from `reader`, returning `Ok(None)` only on clean EOF at frame start.
    pub fn read_frame_opt<R: Read>(&self, reader: &mut R) -> Result<Option<RawFrame>, FrameError> {
        self.read_frame_opt_with_limit(reader, self.limits.max_frame_bytes)
    }

    /// Reads one control frame from `reader`, treating EOF as [`FrameError::UnexpectedEof`].
    pub fn read_frame<R: Read>(&self, reader: &mut R) -> Result<RawFrame, FrameError> {
        self.read_frame_opt(reader)?
            .ok_or(FrameError::UnexpectedEof)
    }

    /// Reads one streamed chunk frame bounded by `limits.max_chunk_bytes`.
    pub fn read_chunk_frame<R: Read>(&self, reader: &mut R) -> Result<RawFrame, FrameError> {
        self.read_frame_opt_with_limit(reader, self.limits.max_chunk_bytes)?
            .ok_or(FrameError::UnexpectedEof)
    }

    /// Reads one frame bounded by `max_frame_bytes`, checking length BEFORE allocating.
    pub fn read_frame_opt_with_limit<R: Read>(
        &self,
        reader: &mut R,
        max_frame_bytes: usize,
    ) -> Result<Option<RawFrame>, FrameError> {
        let mut len_buf = [0u8; 4];
        let first = reader.read(&mut len_buf[0..1])?;
        if first == 0 {
            return Ok(None);
        }
        reader.read_exact(&mut len_buf[1..4])?;
        let frame_len = u32::from_be_bytes(len_buf) as usize;

        if frame_len < 4 {
            return Err(FrameError::InvalidFrame(format!(
                "frame_len {frame_len} is smaller than 4-byte JsonLen header"
            )));
        }
        if frame_len > max_frame_bytes {
            return Err(FrameError::FrameTooLarge {
                len: frame_len,
                max: max_frame_bytes,
            });
        }

        let mut body = vec![0u8; frame_len];
        reader.read_exact(&mut body)?;
        self.decode_frame_body(&body, max_frame_bytes).map(Some)
    }

    /// Decodes a complete wire frame including its 4-byte `FrameLen` prefix.
    pub fn decode_frame_slice(&self, wire: &[u8]) -> Result<RawFrame, FrameError> {
        if wire.len() < 4 {
            return Err(FrameError::InvalidFrame(
                "frame buffer shorter than 4-byte FrameLen".into(),
            ));
        }
        let frame_len = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
        if frame_len < 4 {
            return Err(FrameError::InvalidFrame(format!(
                "frame_len {frame_len} is smaller than 4-byte JsonLen header"
            )));
        }
        if frame_len > self.limits.max_frame_bytes {
            return Err(FrameError::FrameTooLarge {
                len: frame_len,
                max: self.limits.max_frame_bytes,
            });
        }
        let expected_total = 4usize
            .checked_add(frame_len)
            .ok_or_else(|| FrameError::InvalidFrame("frame length overflow".into()))?;
        if wire.len() != expected_total {
            return Err(FrameError::InvalidFrame(format!(
                "expected {expected_total} total bytes, got {}",
                wire.len()
            )));
        }
        self.decode_frame_body(&wire[4..], self.limits.max_frame_bytes)
    }

    /// Decodes a frame body (`[JsonLen:4][JsonHeader][RawPayload]`) after bounds check.
    pub fn decode_frame_body(
        &self,
        body: &[u8],
        max_frame_bytes: usize,
    ) -> Result<RawFrame, FrameError> {
        if body.len() < 4 {
            return Err(FrameError::InvalidFrame(
                "frame body shorter than 4-byte JsonLen".into(),
            ));
        }
        if body.len() > max_frame_bytes {
            return Err(FrameError::FrameTooLarge {
                len: body.len(),
                max: max_frame_bytes,
            });
        }

        let json_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
        let json_end = 4usize
            .checked_add(json_len)
            .ok_or_else(|| FrameError::InvalidFrame("JsonLen overflow".into()))?;
        if json_end > body.len() {
            return Err(FrameError::InvalidFrame(format!(
                "JsonLen {json_len} exceeds frame body length {}",
                body.len()
            )));
        }

        let json_bytes = &body[4..json_end];
        check_json_depth(json_bytes, self.limits.max_json_depth)?;

        let header: JsonValue = serde_json::from_slice(json_bytes)
            .map_err(|e| FrameError::InvalidJson(e.to_string()))?;
        if !header.is_object() {
            return Err(FrameError::InvalidFrame(
                "frame JsonHeader must be a JSON object".into(),
            ));
        }
        if header
            .get("stream")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            && body.len() > self.limits.max_chunk_bytes
        {
            return Err(FrameError::FrameTooLarge {
                len: body.len(),
                max: self.limits.max_chunk_bytes,
            });
        }

        let payload = body[json_end..].to_vec();
        Ok(RawFrame { header, payload })
    }

    /// Serializes a header + raw payload into wire bytes using `limits.max_frame_bytes`.
    pub fn encode_frame(
        &self,
        header: &JsonValue,
        payload: &[u8],
    ) -> Result<Vec<u8>, FrameError> {
        self.encode_frame_with_limit(header, payload, self.limits.max_frame_bytes)
    }

    /// Serializes a header + raw payload into wire bytes enforcing `max_frame_bytes`.
    pub fn encode_frame_with_limit(
        &self,
        header: &JsonValue,
        payload: &[u8],
        max_frame_bytes: usize,
    ) -> Result<Vec<u8>, FrameError> {
        if !header.is_object() {
            return Err(FrameError::InvalidFrame(
                "frame JsonHeader must be a JSON object".into(),
            ));
        }
        let json_bytes =
            serde_json::to_vec(header).map_err(|e| FrameError::InvalidJson(e.to_string()))?;
        check_json_depth(&json_bytes, self.limits.max_json_depth)?;

        let json_len = u32::try_from(json_bytes.len())
            .map_err(|_| FrameError::InvalidFrame("JsonHeader exceeds u32 length".into()))?;
        let body_len = 4usize
            .checked_add(json_bytes.len())
            .and_then(|n| n.checked_add(payload.len()))
            .ok_or_else(|| FrameError::InvalidFrame("frame length overflow".into()))?;
        if body_len > max_frame_bytes {
            return Err(FrameError::FrameTooLarge {
                len: body_len,
                max: max_frame_bytes,
            });
        }
        let frame_len = u32::try_from(body_len)
            .map_err(|_| FrameError::InvalidFrame("FrameLen exceeds u32 length".into()))?;

        let mut out = Vec::with_capacity(4 + body_len);
        out.extend_from_slice(&frame_len.to_be_bytes());
        out.extend_from_slice(&json_len.to_be_bytes());
        out.extend_from_slice(&json_bytes);
        out.extend_from_slice(payload);
        Ok(out)
    }

    /// Writes a control frame to `writer` and flushes.
    pub fn write_frame<W: Write>(
        &self,
        writer: &mut W,
        header: &JsonValue,
        payload: &[u8],
    ) -> Result<(), FrameError> {
        let bytes = self.encode_frame(header, payload)?;
        writer.write_all(&bytes)?;
        writer.flush()?;
        Ok(())
    }

    /// Writes a streamed chunk frame bounded by `limits.max_chunk_bytes` and flushes.
    pub fn write_chunk_frame<W: Write>(
        &self,
        writer: &mut W,
        header: &JsonValue,
        payload: &[u8],
    ) -> Result<(), FrameError> {
        let bytes =
            self.encode_frame_with_limit(header, payload, self.limits.max_chunk_bytes)?;
        writer.write_all(&bytes)?;
        writer.flush()?;
        Ok(())
    }

    /// Executes the server-side `hello` -> `welcome` handshake per §2.2.
    ///
    /// Expects `{"op":"hello","vsn":1}` and replies with
    /// `{"op":"welcome","vsn":1,"protocol":"eh-tine"}`. Any framing or version
    /// mismatch returns an error so the caller closes the worker link.
    pub fn server_handshake<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), FrameError> {
        let frame = self.read_frame(reader)?;
        if !frame.payload.is_empty() {
            return Err(FrameError::HandshakeFailed(
                "hello frame must not carry a binary payload".into(),
            ));
        }
        let op = frame.op().unwrap_or("");
        if op != "hello" {
            return Err(FrameError::HandshakeFailed(format!(
                "expected op `hello`, got `{op}`"
            )));
        }
        let vsn = frame
            .header
            .get("vsn")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| FrameError::HandshakeFailed("missing integer `vsn` in hello".into()))?;
        if vsn != u64::from(PROTOCOL_VERSION) {
            return Err(FrameError::HandshakeFailed(format!(
                "unsupported protocol version {vsn}, expected {PROTOCOL_VERSION}"
            )));
        }

        let welcome = serde_json::json!({
            "op": "welcome",
            "vsn": PROTOCOL_VERSION,
            "protocol": PROTOCOL_NAME,
        });
        self.write_frame(writer, &welcome, &[])
    }

    /// Executes the client-side `hello` -> `welcome` handshake per §2.2.
    pub fn client_handshake<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<JsonValue, FrameError> {
        let hello = serde_json::json!({
            "op": "hello",
            "vsn": PROTOCOL_VERSION,
        });
        self.write_frame(writer, &hello, &[])?;
        let frame = self.read_frame(reader)?;
        let op = frame.op().unwrap_or("");
        if op != "welcome" {
            return Err(FrameError::HandshakeFailed(format!(
                "expected op `welcome`, got `{op}`"
            )));
        }
        let vsn = frame.header.get("vsn").and_then(|v| v.as_u64()).unwrap_or(0);
        if vsn != u64::from(PROTOCOL_VERSION) {
            return Err(FrameError::HandshakeFailed(format!(
                "welcome version mismatch: {vsn}"
            )));
        }
        let proto = frame
            .header
            .get("protocol")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if proto != PROTOCOL_NAME {
            return Err(FrameError::HandshakeFailed(format!(
                "welcome protocol mismatch: `{proto}`"
            )));
        }
        Ok(frame.header)
    }
}
