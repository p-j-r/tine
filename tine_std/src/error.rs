use serde::{Deserialize, Serialize};
use std::fmt;

/// Structured error returned by `tine_std` operations and `cx` capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TineError {
    Io(String),
    PermissionDenied(String),
    NotFound(String),
    InvalidInput(String),
    Json(String),
    Regex(String),
    Csv(String),
    Patch(String),
    Host(String),
    Limit(String),
    Conflict(String),
    Rejected(String),
    TooLarge(String),
    Unavailable(String),
    Other(String),
    Custom(String),
}

pub type Result<T> = std::result::Result<T, TineError>;

impl TineError {
    /// Maps a Wot server error code onto a [`TineError`] variant per `cx.vc` §5.
    pub fn from_wot_code(code: &str, message: impl Into<String>) -> Self {
        let msg = message.into();
        match tine_proto::map_wot_error_code(code) {
            tine_proto::WotErrorKind::NotFound => Self::NotFound(msg),
            tine_proto::WotErrorKind::PermissionDenied => Self::PermissionDenied(msg),
            tine_proto::WotErrorKind::Conflict => Self::Conflict(msg),
            tine_proto::WotErrorKind::Rejected => Self::Rejected(msg),
            tine_proto::WotErrorKind::TooLarge => Self::TooLarge(msg),
            tine_proto::WotErrorKind::Unavailable => Self::Unavailable(msg),
            tine_proto::WotErrorKind::Other => Self::Other(msg),
        }
    }
}

impl fmt::Display for TineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TineError::Io(m) => write!(f, "io error: {m}"),
            TineError::PermissionDenied(m) => write!(f, "permission denied: {m}"),
            TineError::NotFound(m) => write!(f, "not found: {m}"),
            TineError::InvalidInput(m) => write!(f, "invalid input: {m}"),
            TineError::Json(m) => write!(f, "json error: {m}"),
            TineError::Regex(m) => write!(f, "regex error: {m}"),
            TineError::Csv(m) => write!(f, "csv error: {m}"),
            TineError::Patch(m) => write!(f, "patch error: {m}"),
            TineError::Host(m) => write!(f, "host error: {m}"),
            TineError::Limit(m) => write!(f, "limit exceeded: {m}"),
            TineError::Conflict(m) => write!(f, "conflict: {m}"),
            TineError::Rejected(m) => write!(f, "rejected: {m}"),
            TineError::TooLarge(m) => write!(f, "too large: {m}"),
            TineError::Unavailable(m) => write!(f, "unavailable: {m}"),
            TineError::Other(m) => write!(f, "{m}"),
            TineError::Custom(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for TineError {}

impl From<std::io::Error> for TineError {
    fn from(err: std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::NotFound => TineError::NotFound(err.to_string()),
            std::io::ErrorKind::PermissionDenied => TineError::PermissionDenied(err.to_string()),
            std::io::ErrorKind::InvalidInput => TineError::InvalidInput(err.to_string()),
            _ => TineError::Io(err.to_string()),
        }
    }
}

impl From<serde_json::Error> for TineError {
    fn from(err: serde_json::Error) -> Self {
        TineError::Json(err.to_string())
    }
}

impl From<String> for TineError {
    fn from(msg: String) -> Self {
        TineError::Custom(msg)
    }
}

impl From<&str> for TineError {
    fn from(msg: &str) -> Self {
        TineError::Custom(msg.to_string())
    }
}

impl From<std::num::ParseIntError> for TineError {
    fn from(err: std::num::ParseIntError) -> Self {
        TineError::InvalidInput(err.to_string())
    }
}

impl From<std::num::ParseFloatError> for TineError {
    fn from(err: std::num::ParseFloatError) -> Self {
        TineError::InvalidInput(err.to_string())
    }
}

impl From<std::str::ParseBoolError> for TineError {
    fn from(err: std::str::ParseBoolError) -> Self {
        TineError::InvalidInput(err.to_string())
    }
}

impl From<std::char::ParseCharError> for TineError {
    fn from(err: std::char::ParseCharError) -> Self {
        TineError::InvalidInput(err.to_string())
    }
}

impl From<std::convert::Infallible> for TineError {
    fn from(err: std::convert::Infallible) -> Self {
        match err {}
    }
}
