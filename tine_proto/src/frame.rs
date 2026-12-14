//! §2.2 framed `eh-tine` wire protocol codec (Canonical RFC 8949 CBOR and UTF-8 JSON).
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

use crate::cbor::{decode_cbor, encode_cbor, extract_best_effort_cbor_ids};

/// Wire protocol identifier advertised in `welcome` / `pong`.
pub const PROTOCOL_NAME: &str = "eh-tine";
/// Protocol version for JSON fallback encoding.
pub const PROTOCOL_VERSION_JSON: u32 = 1;
/// Protocol version for canonical RFC 8949 CBOR encoding.
pub const PROTOCOL_VERSION_CBOR: u32 = 2;
/// Primary supported protocol version (`vsn: 2` CBOR).
pub const PROTOCOL_VERSION: u32 = PROTOCOL_VERSION_CBOR;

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

/// Wire encoding negotiated during handshake (`hello`/`ping`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireEncoding {
    #[default]
    Json,
    Cbor,
}

impl WireEncoding {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Cbor => "cbor",
        }
    }

    #[inline]
    pub const fn protocol_version(self) -> u32 {
        match self {
            Self::Json => PROTOCOL_VERSION_JSON,
            Self::Cbor => PROTOCOL_VERSION_CBOR,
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
    InvalidCbor(String),
    InvalidHeader(String),
    ChunkTooLarge { len: usize, max: usize },
    HandshakeFailed(String),
}

impl FrameError {
    /// Returns `true` for transport or framing-boundary errors (before or during
    /// `reader.read_exact(&mut body)`) where stream alignment is lost or EOF occurred.
    ///
    /// Returns `false` for post-`read_exact` body/header decode failures where the
    /// `{packet, 4}` frame boundary remains intact and the server can emit an `error`
    /// frame and continue serving.
    pub const fn is_fatal(&self) -> bool {
        match self {
            Self::Io(_)
            | Self::UnexpectedEof
            | Self::InvalidFrame(_)
            | Self::FrameTooLarge { .. }
            | Self::HandshakeFailed(_) => true,
            Self::JsonNestingExceeded { .. }
            | Self::InvalidJson(_)
            | Self::InvalidCbor(_)
            | Self::InvalidHeader(_)
            | Self::ChunkTooLarge { .. } => false,
        }
    }

    /// Canonical `op: "error"` wire `kind` string corresponding to this error.
    pub const fn wire_kind(&self) -> &'static str {
        match self {
            Self::InvalidJson(_) => "invalid_json",
            Self::InvalidCbor(_) => "invalid_cbor",
            Self::FrameTooLarge { .. } => "frame_too_large",
            Self::JsonNestingExceeded { .. }
            | Self::InvalidHeader(_)
            | Self::ChunkTooLarge { .. } => "invalid_request",
            Self::Io(_)
            | Self::UnexpectedEof
            | Self::InvalidFrame(_)
            | Self::HandshakeFailed(_) => "framing_error",
        }
    }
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
            Self::InvalidCbor(msg) => write!(f, "invalid CBOR header: {msg}"),
            Self::InvalidHeader(msg) => write!(f, "invalid frame header: {msg}"),
            Self::ChunkTooLarge { len, max } => {
                write!(f, "chunk frame length {len} exceeds maximum {max} bytes")
            }
            Self::HandshakeFailed(msg) => write!(f, "protocol handshake failed: {msg}"),
        }
    }
}

/// Recoverable post-`read_exact` header/body decode failure along with any best-effort
/// correlation metadata (`id` / `session_id`) extracted from the header.
#[derive(Debug, Clone, PartialEq)]
pub struct RecoverableFrameError {
    pub error: FrameError,
    pub id: Option<JsonValue>,
    pub session_id: Option<String>,
}

impl RecoverableFrameError {
    /// Builds an `op: "error"` wire frame header carrying `error.wire_kind()`,
    /// `error.to_string()`, and any best-effort `session_id` / `id`.
    pub fn to_error_header(&self) -> JsonValue {
        let mut obj = serde_json::Map::new();
        obj.insert("op".to_string(), JsonValue::String("error".to_string()));
        obj.insert(
            "kind".to_string(),
            JsonValue::String(self.error.wire_kind().to_string()),
        );
        obj.insert(
            "message".to_string(),
            JsonValue::String(self.error.to_string()),
        );
        if let Some(ref sid) = self.session_id {
            obj.insert("session_id".to_string(), JsonValue::String(sid.clone()));
        }
        if let Some(ref id) = self.id {
            obj.insert("id".to_string(), id.clone());
        }
        JsonValue::Object(obj)
    }
}

/// Partitioned result of reading one `{packet, 4}` wire frame.
#[derive(Debug, Clone, PartialEq)]
pub enum ReadFrameOutcome {
    /// Clean EOF at a frame boundary before any length-prefix bytes were read.
    Eof,
    /// Successfully decoded frame.
    Frame(RawFrame),
    /// Recoverable post-`read_exact` body/header decode failure (stream stays aligned).
    RecoverableError(RecoverableFrameError),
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

    /// Reads one control frame, explicitly partitioning fatal framing/transport errors
    /// (`Err(err)` with `err.is_fatal() == true`) from recoverable post-`read_exact`
    /// body/header decode failures (`Ok(ReadFrameOutcome::RecoverableError(...))`).
    pub fn read_frame_partitioned<R: Read>(
        &self,
        reader: &mut R,
    ) -> Result<ReadFrameOutcome, FrameError> {
        let Some(body) = read_raw_frame_body(reader, self.limits.max_frame_bytes)? else {
            return Ok(ReadFrameOutcome::Eof);
        };
        match self.decode_frame_body_partitioned(&body, self.limits.max_frame_bytes, self.encoding) {
            Ok(frame) => Ok(ReadFrameOutcome::Frame(frame)),
            Err(rec) => Ok(ReadFrameOutcome::RecoverableError(rec)),
        }
    }

    fn read_frame_opt_with_encoding<R: Read>(
        &self,
        reader: &mut R,
        max_frame_bytes: usize,
        encoding: WireEncoding,
    ) -> Result<Option<RawFrame>, FrameError> {
        // Phase 1 (fatal if Err): read 4-byte length prefix, validate frame bounds, and
        // read the exact body bytes into memory so stream alignment is preserved afterward.
        let Some(body) = read_raw_frame_body(reader, max_frame_bytes)? else {
            return Ok(None);
        };
        // Phase 2 (recoverable if Err): decode header and check header/chunk limits on the
        // complete frame body without losing `{packet, 4}` framing alignment.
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
        if body.len() > max_frame_bytes {
            return Err(FrameError::FrameTooLarge {
                len: body.len(),
                max: max_frame_bytes,
            });
        }
        self.decode_frame_body_partitioned(body, max_frame_bytes, encoding)
            .map_err(|rec| rec.error)
    }

    fn decode_frame_body_partitioned(
        &self,
        body: &[u8],
        max_frame_bytes: usize,
        encoding: WireEncoding,
    ) -> Result<RawFrame, RecoverableFrameError> {
        if body.len() < 4 {
            return Err(RecoverableFrameError {
                error: FrameError::InvalidHeader(
                    "frame body shorter than 4-byte HeaderLen".into(),
                ),
                id: None,
                session_id: None,
            });
        }
        if body.len() > max_frame_bytes {
            return Err(RecoverableFrameError {
                error: FrameError::FrameTooLarge {
                    len: body.len(),
                    max: max_frame_bytes,
                },
                id: None,
                session_id: None,
            });
        }

        let header_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
        let Some(header_end) = 4usize.checked_add(header_len) else {
            return Err(RecoverableFrameError {
                error: FrameError::InvalidHeader("HeaderLen overflow".into()),
                id: None,
                session_id: None,
            });
        };
        if header_end > body.len() {
            return Err(RecoverableFrameError {
                error: FrameError::InvalidHeader(format!(
                    "HeaderLen {header_len} exceeds frame body length {}",
                    body.len()
                )),
                id: None,
                session_id: None,
            });
        }

        let header_bytes = &body[4..header_end];
        let header = match encoding {
            WireEncoding::Json => {
                if let Err(err) = check_json_depth(header_bytes, self.limits.max_json_depth) {
                    let (id, session_id) = extract_best_effort_json_ids(header_bytes);
                    return Err(RecoverableFrameError {
                        error: err,
                        id,
                        session_id,
                    });
                }
                match serde_json::from_slice::<JsonValue>(header_bytes) {
                    Ok(val) => val,
                    Err(e) => {
                        let (id, session_id) = extract_best_effort_json_ids(header_bytes);
                        return Err(RecoverableFrameError {
                            error: FrameError::InvalidJson(e.to_string()),
                            id,
                            session_id,
                        });
                    }
                }
            }
            WireEncoding::Cbor => match decode_cbor(header_bytes, self.limits.max_json_depth) {
                Ok(val) => val,
                Err(err) => {
                    let (id, session_id) = extract_best_effort_cbor_ids(header_bytes);
                    return Err(RecoverableFrameError {
                        error: err,
                        id,
                        session_id,
                    });
                }
            },
        };
        if !header.is_object() {
            return Err(RecoverableFrameError {
                error: FrameError::InvalidHeader(
                    "frame header must be a JSON object or CBOR map".into(),
                ),
                id: None,
                session_id: None,
            });
        }
        if header
            .get("stream")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            && body.len() > self.limits.max_chunk_bytes
        {
            let id = header.get("id").cloned();
            let session_id = header
                .get("session_id")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            return Err(RecoverableFrameError {
                error: FrameError::ChunkTooLarge {
                    len: body.len(),
                    max: self.limits.max_chunk_bytes,
                },
                id,
                session_id,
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
            WireEncoding::Cbor => encode_cbor(header)?,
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
            WireEncoding::Cbor => {
                let val = serde_json::to_value(header)
                    .map_err(|e| FrameError::InvalidJson(e.to_string()))?;
                if !val.is_object() {
                    return Err(FrameError::InvalidFrame(
                        "frame JsonHeader must be a JSON object".into(),
                    ));
                }
                encode_cbor(&val)?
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

    /// Executes the server-side `hello`/`ping` -> `welcome`/`pong` handshake per §2.2,
    /// sniffing JSON vs CBOR on the first header, negotiating [`WireEncoding`],
    /// and updating `self.encoding`.
    pub fn server_handshake_negotiate<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<WireEncoding, FrameError> {
        let Some(body) = read_raw_frame_body(reader, self.limits.max_frame_bytes)? else {
            return Err(FrameError::UnexpectedEof);
        };
        if body.len() < 4 {
            return Err(FrameError::HandshakeFailed(
                "handshake frame body shorter than 4-byte HeaderLen".into(),
            ));
        }
        let header_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
        let Some(header_end) = 4usize.checked_add(header_len) else {
            return Err(FrameError::HandshakeFailed(
                "handshake HeaderLen overflow".into(),
            ));
        };
        if header_end > body.len() {
            return Err(FrameError::HandshakeFailed(format!(
                "handshake HeaderLen {header_len} exceeds frame body length {}",
                body.len()
            )));
        }
        let header_bytes = &body[4..header_end];
        let handshake_encoding = sniff_handshake_encoding(header_bytes)?;
        let frame = self
            .decode_frame_body_with_encoding(&body, self.limits.max_frame_bytes, handshake_encoding)
            .map_err(|e| match e {
                FrameError::FrameTooLarge { .. } => e,
                other => FrameError::HandshakeFailed(other.to_string()),
            })?;
        if !frame.payload.is_empty() {
            return Err(FrameError::HandshakeFailed(
                "handshake frame must not carry a binary payload".into(),
            ));
        }
        let op = frame.op().unwrap_or("");
        if op != "hello" && op != "ping" {
            return Err(FrameError::HandshakeFailed(format!(
                "expected op `hello` or `ping`, got `{op}`"
            )));
        }
        let explicit_vsn = frame.header.get("vsn").is_some();
        let vsn = match frame.header.get("vsn") {
            Some(v) => v.as_u64().ok_or_else(|| {
                FrameError::HandshakeFailed("invalid non-integer `vsn` in handshake".into())
            })?,
            None if op == "ping" => u64::from(handshake_encoding.protocol_version()),
            None => {
                return Err(FrameError::HandshakeFailed(
                    "missing integer `vsn` in hello".into(),
                ));
            }
        };
        if vsn != u64::from(PROTOCOL_VERSION_JSON) && vsn != u64::from(PROTOCOL_VERSION_CBOR) {
            return Err(FrameError::HandshakeFailed(format!(
                "unsupported protocol version {vsn}, expected {} or {}",
                PROTOCOL_VERSION_JSON, PROTOCOL_VERSION_CBOR
            )));
        }

        let negotiated = match frame.header.get("encoding") {
            None => {
                if vsn == u64::from(PROTOCOL_VERSION_CBOR) {
                    WireEncoding::Cbor
                } else {
                    WireEncoding::Json
                }
            }
            Some(val) => match val.as_str() {
                Some("json") => WireEncoding::Json,
                Some("cbor") => WireEncoding::Cbor,
                _ => {
                    return Err(FrameError::HandshakeFailed(format!(
                        "unsupported wire encoding `{val}` in handshake"
                    )));
                }
            },
        };
        if explicit_vsn && vsn != u64::from(negotiated.protocol_version()) {
            return Err(FrameError::HandshakeFailed(format!(
                "handshake version {vsn} conflicts with encoding `{}`",
                negotiated.as_str()
            )));
        }

        let resp_op = if op == "ping" { "pong" } else { "welcome" };
        let resp_vsn = negotiated.protocol_version();
        let mut welcome = serde_json::json!({
            "op": resp_op,
            "vsn": resp_vsn,
            "protocol": PROTOCOL_NAME,
            "encoding": negotiated.as_str(),
        });
        if let Some(id) = frame.header.get("id").cloned()
            && let Some(obj) = welcome.as_object_mut()
        {
            obj.insert("id".to_string(), id);
        }
        let bytes = self.encode_frame_with_encoding(
            &welcome,
            &[],
            self.limits.max_frame_bytes,
            handshake_encoding,
        )?;
        writer.write_all(&bytes)?;
        writer.flush()?;

        self.encoding = negotiated;
        Ok(negotiated)
    }

    /// Executes the server-side `hello`/`ping` -> `welcome`/`pong` handshake per §2.2.
    pub fn server_handshake<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), FrameError> {
        self.server_handshake_negotiate(reader, writer).map(|_| ())
    }

    /// Executes the client-side `hello` -> `welcome` handshake using `self.encoding`.
    pub fn client_handshake<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<JsonValue, FrameError> {
        let enc = self.encoding;
        let expected_vsn = enc.protocol_version();
        let hello = serde_json::json!({
            "op": "hello",
            "vsn": expected_vsn,
            "encoding": enc.as_str(),
        });
        let bytes = self.encode_frame_with_encoding(
            &hello,
            &[],
            self.limits.max_frame_bytes,
            enc,
        )?;
        writer.write_all(&bytes)?;
        writer.flush()?;

        let frame = self
            .read_frame_opt_with_encoding(reader, self.limits.max_frame_bytes, enc)?
            .ok_or(FrameError::UnexpectedEof)?;
        validate_welcome(&frame, expected_vsn)?;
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
        let expected_vsn = encoding.protocol_version();
        let hello = serde_json::json!({
            "op": "hello",
            "vsn": expected_vsn,
            "encoding": encoding.as_str(),
        });
        let bytes = self.encode_frame_with_encoding(
            &hello,
            &[],
            self.limits.max_frame_bytes,
            encoding,
        )?;
        writer.write_all(&bytes)?;
        writer.flush()?;

        let frame = self
            .read_frame_opt_with_encoding(reader, self.limits.max_frame_bytes, encoding)?
            .ok_or(FrameError::UnexpectedEof)?;
        validate_welcome(&frame, expected_vsn)?;

        match encoding {
            WireEncoding::Cbor => {
                let server_enc = frame.header.get("encoding").and_then(|v| v.as_str());
                if server_enc != Some("cbor") {
                    return Err(FrameError::HandshakeFailed(format!(
                        "server did not accept `cbor` encoding (welcome encoding: {server_enc:?})"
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

fn sniff_handshake_encoding(header_bytes: &[u8]) -> Result<WireEncoding, FrameError> {
    let idx = skip_json_ws(header_bytes, 0);
    if header_bytes.get(idx).copied() == Some(b'{') {
        return Ok(WireEncoding::Json);
    }
    if matches!(header_bytes.first().copied(), Some(0xa0..=0xbf)) {
        return Ok(WireEncoding::Cbor);
    }
    Err(FrameError::HandshakeFailed(
        "handshake header must be a JSON object or CBOR map".into(),
    ))
}

fn validate_welcome(frame: &RawFrame, expected_vsn: u32) -> Result<(), FrameError> {
    let op = frame.op().unwrap_or("");
    if op != "welcome" {
        return Err(FrameError::HandshakeFailed(format!(
            "expected op `welcome`, got `{op}`"
        )));
    }
    let vsn = frame.header.get("vsn").and_then(|v| v.as_u64()).unwrap_or(0);
    if vsn != u64::from(expected_vsn) {
        return Err(FrameError::HandshakeFailed(format!(
            "welcome version mismatch: expected {expected_vsn}, got {vsn}"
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

/// Phase 1 frame reader: validates `FrameLen` and reads the exact body bytes.
/// Any error returned here means stream framing alignment is lost or EOF occurred.
fn read_raw_frame_body<R: Read>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<Option<Vec<u8>>, FrameError> {
    let mut len_buf = [0u8; 4];
    let first = loop {
        match reader.read(&mut len_buf[0..1]) {
            Ok(n) => break n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    };
    if first == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut len_buf[1..4])?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;

    if frame_len < 4 {
        return Err(FrameError::InvalidFrame(format!(
            "frame_len {frame_len} is smaller than 4-byte HeaderLen prefix"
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
    Ok(Some(body))
}

/// Best-effort iterative depth-1 scanner extracting top-level scalar `"id"` and
/// string `"session_id"` from malformed or depth-exceeded JSON header bytes without recursion.
fn extract_best_effort_json_ids(bytes: &[u8]) -> (Option<JsonValue>, Option<String>) {
    let mut i = skip_json_ws(bytes, 0);
    if bytes.get(i).copied() != Some(b'{') {
        return (None, None);
    }
    i += 1;

    let mut id: Option<JsonValue> = None;
    let mut session_id: Option<String> = None;

    loop {
        i = skip_json_ws(bytes, i);
        match bytes.get(i).copied() {
            Some(b',') => {
                i += 1;
                continue;
            }
            Some(b'"') => {}
            _ => break,
        }

        let Some(key_end) = scan_json_string_end(bytes, i) else {
            break;
        };
        let Ok(key) = serde_json::from_slice::<String>(&bytes[i..=key_end]) else {
            break;
        };
        i = skip_json_ws(bytes, key_end + 1);
        if bytes.get(i).copied() != Some(b':') {
            break;
        }
        i = skip_json_ws(bytes, i + 1);
        if i >= bytes.len() {
            break;
        }

        let next = match bytes[i] {
            b'"' => {
                let Some(val_end) = scan_json_string_end(bytes, i) else {
                    break;
                };
                let slice = &bytes[i..=val_end];
                if key == "session_id"
                    && session_id.is_none()
                    && let Ok(s) = serde_json::from_slice::<String>(slice)
                {
                    session_id = Some(s);
                } else if key == "id"
                    && id.is_none()
                    && let Ok(v) = serde_json::from_slice::<JsonValue>(slice)
                {
                    id = Some(v);
                }
                val_end + 1
            }
            b'{' | b'[' => {
                let Some(val_end) = scan_json_container_end(bytes, i) else {
                    break;
                };
                val_end + 1
            }
            _ => {
                let start = i;
                while i < bytes.len() && !matches!(bytes[i], b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n')
                {
                    i += 1;
                }
                if i == start {
                    break;
                }
                if key == "id"
                    && id.is_none()
                    && let Ok(v) = serde_json::from_slice::<JsonValue>(&bytes[start..i])
                {
                    id = Some(v);
                }
                i
            }
        };

        i = next;
        if id.is_some() && session_id.is_some() {
            break;
        }
    }

    (id, session_id)
}

#[inline]
fn skip_json_ws(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t' | b'\r' | b'\n') {
        idx += 1;
    }
    idx
}

fn scan_json_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start).copied() != Some(b'"') {
        return None;
    }
    let mut i = start + 1;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn scan_json_container_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth: usize = 0;
    let mut i = start;
    let mut in_string = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'{' | b'[' => depth = depth.saturating_add(1),
                b'}' | b']' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}
