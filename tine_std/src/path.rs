use crate::error::{Result, TineError};
use globset::Glob;

/// Normalize a POSIX-style relative path deterministically (collapsing `.` and redundant `/`).
/// Rejects paths attempting to escape root (`..`) or containing NUL bytes.
pub fn normalize(path: &str) -> Result<String> {
    if path.contains('\0') {
        return Err(TineError::InvalidInput("path contains NUL byte".into()));
    }
    let replaced = path.replace('\\', "/");
    if replaced.starts_with('/') {
        return Err(TineError::PermissionDenied(
            "absolute paths are forbidden; paths must be relative to the capability root".into(),
        ));
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(TineError::PermissionDenied(format!(
                        "path escapes capability root: {path}"
                    )));
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Ok(".".to_string())
    } else {
        Ok(parts.join("/"))
    }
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

/// Returns `true` for Grove/harness protected paths (`.grove/`, `.eh/`, `OWNERS`, `protected_paths`).
pub fn is_protected_vc_path(norm_path: &str) -> bool {
    let trimmed = norm_path.trim_start_matches("./");
    trimmed
        .split('/')
        .any(|seg| matches!(seg, ".grove" | ".eh" | "OWNERS" | "protected_paths"))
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
