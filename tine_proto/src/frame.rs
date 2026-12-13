//! §2.2 framed `eh-tine` wire protocol codec (JSON and optional ETF).
//!
//! Wire layout:
//! `<<FrameLen:32/big-unsigned, HeaderLen:32/big-unsigned, Header:HeaderLen/binary, RawPayload/binary>>`
//!
//! `FrameLen` is the byte length of `[HeaderLen:4][Header][RawPayload]` following
//! the 4-byte `FrameLen` prefix (`FrameLen == 4 + HeaderLen + RawPayload.len()`).
//! Bounds (`max_frame_bytes`, `max_chunk_bytes`, `max_json_depth`) are validated
//! before allocation or header decoding.

use std::fmt;
use std::io::{Read, Write};

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::etf::{decode_etf, encode_etf};

/// Wire protocol identifier advertised in `welcome`.
pub const PROTOCOL_NAME: &str = "eh-tine";
/// Supported protocol version for `hello` / `welcome`.
pub const PROTOCOL_VERSION: u32 = 1;

/// Default maximum control frame body size (4 MiB).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum streamed chunk frame body size (1 MiB).
pub const DEFAULT_MAX_CHUNK_BYTES: usize = 1024 * 1024;
/// Default maximum header nesting depth checked before decoding.
pub const DEFAULT_MAX_JSON_DEPTH: usize = 64;

/// Configurable frame size and header depth bounds for [`FrameCodec`].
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

/// Wire encoding negotiated during `hello` / `welcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireEncoding {
    #[default]
    Json,
    Etf,
}

impl WireEncoding {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Etf => "etf",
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

/// Decoded §2.2 frame consisting of a parsed header object and raw payload bytes.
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

/// Reader/writer for §2.2 length-prefixed header + binary payload frames.
#[derive(Debug, Clone, Copy, Default)]
pub struct FrameCodec {
    pub limits: FrameLimits,
    pub encoding: WireEncoding,
}

impl FrameCodec {
    pub fn new(limits: FrameLimits) -> Self {
        Self {
            limits,
            encoding: WireEncoding::Json,
        }
    }

    pub fn with_encoding(limits: FrameLimits, encoding: WireEncoding) -> Self {
        Self { limits, encoding }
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
        self.read_frame_opt_with_encoding(reader, max_frame_bytes, self.encoding)
    }

    fn read_frame_opt_with_encoding<R: Read>(
        &self,
        reader: &mut R,
        max_frame_bytes: usize,
        encoding: WireEncoding,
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
        self.decode_frame_body_with_encoding(&body, max_frame_bytes, encoding)
            .map(Some)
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

    /// Decodes a frame body (`[HeaderLen:4][Header][RawPayload]`) after bounds check.
    pub fn decode_frame_body(
        &self,
        body: &[u8],
        max_frame_bytes: usize,
    ) -> Result<RawFrame, FrameError> {
        self.decode_frame_body_with_encoding(body, max_frame_bytes, self.encoding)
    }

    fn decode_frame_body_with_encoding(
        &self,
        body: &[u8],
        max_frame_bytes: usize,
        encoding: WireEncoding,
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

        let header_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
        let header_end = 4usize
            .checked_add(header_len)
            .ok_or_else(|| FrameError::InvalidFrame("JsonLen overflow".into()))?;
        if header_end > body.len() {
            return Err(FrameError::InvalidFrame(format!(
                "JsonLen {header_len} exceeds frame body length {}",
                body.len()
            )));
        }

        let header_bytes = &body[4..header_end];
        let header = match encoding {
            WireEncoding::Json => {
                check_json_depth(header_bytes, self.limits.max_json_depth)?;
                serde_json::from_slice(header_bytes)
                    .map_err(|e| FrameError::InvalidJson(e.to_string()))?
            }
            WireEncoding::Etf => decode_etf(header_bytes, self.limits.max_json_depth)?,
        };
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

        let payload = body[header_end..].to_vec();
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
        self.encode_frame_with_encoding(header, payload, max_frame_bytes, self.encoding)
    }

    fn encode_frame_with_encoding(
        &self,
        header: &JsonValue,
        payload: &[u8],
        max_frame_bytes: usize,
        encoding: WireEncoding,
    ) -> Result<Vec<u8>, FrameError> {
        if !header.is_object() {
            return Err(FrameError::InvalidFrame(
                "frame JsonHeader must be a JSON object".into(),
            ));
        }
        let header_bytes = match encoding {
            WireEncoding::Json => {
                serde_json::to_vec(header).map_err(|e| FrameError::InvalidJson(e.to_string()))?
            }
            WireEncoding::Etf => encode_etf(header)?,
        };
        assemble_wire_frame(&header_bytes, payload, max_frame_bytes)
    }

    /// Serializes a typed `Serialize` header + raw payload using `limits.max_frame_bytes`.
    pub fn encode_typed_frame<T: Serialize>(
        &self,
        header: &T,
        payload: &[u8],
    ) -> Result<Vec<u8>, FrameError> {
        self.encode_typed_frame_with_limit(header, payload, self.limits.max_frame_bytes)
    }

    /// Serializes a typed `Serialize` header + raw payload enforcing `max_frame_bytes`.
    pub fn encode_typed_frame_with_limit<T: Serialize>(
        &self,
        header: &T,
        payload: &[u8],
        max_frame_bytes: usize,
    ) -> Result<Vec<u8>, FrameError> {
        let header_bytes = match self.encoding {
            WireEncoding::Json => {
                let bytes = serde_json::to_vec(header)
                    .map_err(|e| FrameError::InvalidJson(e.to_string()))?;
                if bytes.first().copied() != Some(b'{') {
                    return Err(FrameError::InvalidFrame(
                        "frame JsonHeader must be a JSON object".into(),
                    ));
                }
                bytes
            }
            WireEncoding::Etf => {
                let val = serde_json::to_value(header)
                    .map_err(|e| FrameError::InvalidJson(e.to_string()))?;
                if !val.is_object() {
                    return Err(FrameError::InvalidFrame(
                        "frame JsonHeader must be a JSON object".into(),
                    ));
                }
                encode_etf(&val)?
            }
        };
        assemble_wire_frame(&header_bytes, payload, max_frame_bytes)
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

    /// Writes a typed `Serialize` control frame to `writer` and flushes.
    pub fn write_typed_frame<W: Write, T: Serialize>(
        &self,
        writer: &mut W,
        header: &T,
        payload: &[u8],
    ) -> Result<(), FrameError> {
        let bytes = self.encode_typed_frame(header, payload)?;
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

    /// Executes the server-side `hello` -> `welcome` handshake per §2.2, returning the
    /// negotiated [`WireEncoding`] and updating `self.encoding`.
    pub fn server_handshake_negotiate<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<WireEncoding, FrameError> {
        let frame = self
            .read_frame_opt_with_encoding(reader, self.limits.max_frame_bytes, WireEncoding::Json)?
            .ok_or(FrameError::UnexpectedEof)?;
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

        let negotiated = match frame.header.get("encoding") {
            None => WireEncoding::Json,
            Some(val) => match val.as_str() {
                Some("json") => WireEncoding::Json,
                Some("etf") => WireEncoding::Etf,
                _ => {
                    return Err(FrameError::HandshakeFailed(format!(
                        "unsupported wire encoding `{val}` in hello"
                    )));
                }
            },
        };

        let welcome = serde_json::json!({
            "op": "welcome",
            "vsn": PROTOCOL_VERSION,
            "protocol": PROTOCOL_NAME,
            "encoding": negotiated.as_str(),
        });
        let bytes = self.encode_frame_with_encoding(
            &welcome,
            &[],
            self.limits.max_frame_bytes,
            WireEncoding::Json,
        )?;
        writer.write_all(&bytes)?;
        writer.flush()?;

        self.encoding = negotiated;
        Ok(negotiated)
    }

    /// Executes the server-side `hello` -> `welcome` handshake per §2.2.
    pub fn server_handshake<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), FrameError> {
        self.server_handshake_negotiate(reader, writer).map(|_| ())
    }

    /// Executes the client-side JSON `hello` -> `welcome` handshake per §2.2.
    pub fn client_handshake<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<JsonValue, FrameError> {
        let hello = serde_json::json!({
            "op": "hello",
            "vsn": PROTOCOL_VERSION,
        });
        let bytes = self.encode_frame_with_encoding(
            &hello,
            &[],
            self.limits.max_frame_bytes,
            WireEncoding::Json,
        )?;
        writer.write_all(&bytes)?;
        writer.flush()?;

        let frame = self
            .read_frame_opt_with_encoding(reader, self.limits.max_frame_bytes, WireEncoding::Json)?
            .ok_or(FrameError::UnexpectedEof)?;
        validate_welcome(&frame)?;
        Ok(frame.header)
    }

    /// Executes the client-side `hello` -> `welcome` handshake requesting `encoding` and
    /// updating `self.encoding` upon success.
    pub fn client_handshake_with_encoding<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        encoding: WireEncoding,
    ) -> Result<JsonValue, FrameError> {
        let hello = serde_json::json!({
            "op": "hello",
            "vsn": PROTOCOL_VERSION,
            "encoding": encoding.as_str(),
        });
        let bytes = self.encode_frame_with_encoding(
            &hello,
            &[],
            self.limits.max_frame_bytes,
            WireEncoding::Json,
        )?;
        writer.write_all(&bytes)?;
        writer.flush()?;

        let frame = self
            .read_frame_opt_with_encoding(reader, self.limits.max_frame_bytes, WireEncoding::Json)?
            .ok_or(FrameError::UnexpectedEof)?;
        validate_welcome(&frame)?;

        match encoding {
            WireEncoding::Etf => {
                let server_enc = frame.header.get("encoding").and_then(|v| v.as_str());
                if server_enc != Some("etf") {
                    return Err(FrameError::HandshakeFailed(format!(
                        "server did not accept `etf` encoding (welcome encoding: {server_enc:?})"
                    )));
                }
            }
            WireEncoding::Json => {
                if let Some(val) = frame.header.get("encoding")
                    && val.as_str() != Some("json")
                {
                    return Err(FrameError::HandshakeFailed(format!(
                        "unexpected welcome encoding `{val}` for JSON handshake"
                    )));
                }
            }
        }

        self.encoding = encoding;
        Ok(frame.header)
    }
}

fn validate_welcome(frame: &RawFrame) -> Result<(), FrameError> {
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
    Ok(())
}

fn assemble_wire_frame(
    header_bytes: &[u8],
    payload: &[u8],
    max_frame_bytes: usize,
) -> Result<Vec<u8>, FrameError> {
    let header_len = u32::try_from(header_bytes.len())
        .map_err(|_| FrameError::InvalidFrame("JsonHeader exceeds u32 length".into()))?;
    let body_len = 4usize
        .checked_add(header_bytes.len())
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
    out.extend_from_slice(&header_len.to_be_bytes());
    out.extend_from_slice(header_bytes);
    out.extend_from_slice(payload);
    Ok(out)
}
