use std::fmt;

/// Errors produced by `tine_bench` while loading fixtures, running benchmarks, or rendering reports.
#[derive(Debug)]
pub enum BenchError {
    Io(std::io::Error),
    Json(serde_json::Error),
    Fixture(String),
    Runner(String),
    Oracle(String),
}

impl fmt::Display for BenchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::Fixture(msg) => write!(f, "fixture error: {msg}"),
            Self::Runner(msg) => write!(f, "runner error: {msg}"),
            Self::Oracle(msg) => write!(f, "oracle error: {msg}"),
        }
    }
}

impl std::error::Error for BenchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Json(e) => Some(e),
            Self::Fixture(_) | Self::Runner(_) | Self::Oracle(_) => None,
        }
    }
}

impl From<std::io::Error> for BenchError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for BenchError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}
