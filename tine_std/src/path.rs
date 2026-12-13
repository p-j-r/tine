use crate::error::{Result, TineError};
use globset::Glob;
pub use tine_proto::{DEFAULT_PROTECTED_VC_PATHS, is_protected_vc_path_with};

/// Normalize a POSIX-style relative path deterministically (collapsing `.` and redundant `/`).
/// Rejects paths attempting to escape root (`..`) or containing NUL bytes.
pub fn normalize(path: &str) -> Result<String> {
    tine_proto::normalize_relative_path(path).map_err(|msg| {
        if msg.contains("NUL") {
            TineError::InvalidInput(msg)
        } else {
            TineError::PermissionDenied(msg)
        }
    })
}

pub fn join(base: &str, child: &str) -> Result<String> {
    let b = normalize(base)?;
    if b == "." {
        normalize(child)
    } else {
        normalize(&format!("{b}/{child}"))
    }
}

pub fn parent(path: &str) -> Option<&str> {
    let trimmed = path.trim_end_matches('/');
    trimmed.rsplit_once('/').map(|(p, _)| p)
}

/// Returns the parent directory of `path`, or `"."` when `path` has no parent segment.
pub fn parent_dir(path: &str) -> String {
    parent(path)
        .filter(|p| !p.is_empty())
        .unwrap_or(".")
        .to_string()
}

/// Returns `true` for Wot/harness protected paths (`.wot/`, `.eh/`, `OWNERS`, `protected_paths`).
pub fn is_protected_vc_path(norm_path: &str) -> bool {
    tine_proto::is_protected_vc_path(norm_path)
}

pub fn file_name(path: &str) -> Option<&str> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return None;
    }
    Some(trimmed.rsplit_once('/').map_or(trimmed, |(_, f)| f))
}

pub fn extension(path: &str) -> Option<&str> {
    let name = file_name(path)?;
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() {
        None
    } else {
        Some(ext)
    }
}

pub fn file_stem(path: &str) -> Option<&str> {
    let name = file_name(path)?;
    match name.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => Some(stem),
        _ => Some(name),
    }
}

pub fn glob_match(pattern: &str, path: &str) -> Result<bool> {
    let glob = Glob::new(pattern).map_err(|e| TineError::InvalidInput(e.to_string()))?;
    let matcher = glob.compile_matcher();
    Ok(matcher.is_match(path))
}
