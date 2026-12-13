use std::fmt;

use tine_vm::VmError;

/// Error returned by snapshot encoding, decoding, migration, inspection, or replay operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapError {
    InvalidMagic,
    UnsupportedVersion(u16),
    UnexpectedEof,
    ChecksumMismatch,
    TrailingBytes(usize),
    InvalidUtf8,
    InvalidChar(u32),
    InvalidTag { kind: &'static str, tag: u8 },
    LengthOverflow,
    LimitExceeded(String),
    DepthLimitExceeded,
    InvalidRegex(String),
    InvalidFormat(String),
    Vm(VmError),
    Replay(String),
}

impl fmt::Display for SnapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "invalid snapshot magic header (expected TINE)"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported snapshot version {v}"),
            Self::UnexpectedEof => write!(f, "unexpected end of snapshot stream"),
            Self::ChecksumMismatch => write!(f, "snapshot BLAKE3 integrity checksum mismatch"),
            Self::TrailingBytes(n) => write!(f, "{n} unexpected trailing byte(s) in snapshot"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 string in snapshot"),
            Self::InvalidChar(c) => write!(f, "invalid Unicode scalar value {c:#x} in snapshot"),
            Self::InvalidTag { kind, tag } => write!(f, "invalid tag {tag} for {kind}"),
            Self::LengthOverflow => write!(f, "encoded length exceeds bounds"),
            Self::LimitExceeded(msg) => write!(f, "snapshot limit exceeded: {msg}"),
            Self::DepthLimitExceeded => write!(f, "snapshot nesting depth limit exceeded"),
            Self::InvalidRegex(msg) => write!(f, "invalid regex pattern in snapshot: {msg}"),
            Self::InvalidFormat(msg) => write!(f, "invalid snapshot format: {msg}"),
            Self::Vm(e) => write!(f, "VM snapshot error: {e}"),
            Self::Replay(msg) => write!(f, "replay error: {msg}"),
        }
    }
}

impl std::error::Error for SnapError {}

impl From<VmError> for SnapError {
    fn from(err: VmError) -> Self {
        Self::Vm(err)
    }
}
