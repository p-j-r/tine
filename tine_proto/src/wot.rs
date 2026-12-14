//! Wot path normalization, protected-path guards, and server error-code mapping.

/// Default protected path segments guarded against modification via `cx.vc`.
pub const DEFAULT_PROTECTED_VC_PATHS: &[&str] = &[".wot", ".eh", "OWNERS", "protected_paths"];

/// Returns the default protected VC path list as owned `String` values.
pub fn default_protected_vc_paths() -> Vec<String> {
    DEFAULT_PROTECTED_VC_PATHS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Returns `true` when `seg` starts with a Windows drive prefix (e.g. `C:` or `C:foo`).
fn has_windows_drive_prefix(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Normalizes a POSIX-style relative path deterministically (collapsing `.` and redundant `/`).
/// Rejects paths containing NUL bytes, leading `/`, Windows drive prefixes (`C:...`), or `..` escaping root.
pub fn normalize_relative_path(path: &str) -> Result<String, String> {
    if path.contains('\0') {
        return Err("path contains NUL byte".to_string());
    }
    let replaced = path.replace('\\', "/");
    if replaced.starts_with('/') {
        return Err(
            "absolute paths are forbidden; paths must be relative to the capability root"
                .to_string(),
        );
    }
    if has_windows_drive_prefix(&replaced) {
        return Err(format!("drive-prefixed paths are forbidden: {path}"));
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(format!("path escapes capability root: {path}"));
                }
            }
            other => {
                if parts.is_empty() && has_windows_drive_prefix(other) {
                    return Err(format!("drive-prefixed paths are forbidden: {path}"));
                }
                parts.push(other);
            }
        }
    }
    if parts.is_empty() {
        Ok(".".to_string())
    } else {
        Ok(parts.join("/"))
    }
}

/// Normalizes slashes, collapses redundant `/` and `.` segments, and trims leading/trailing `/`.
fn normalize_slash_segments(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        if !seg.is_empty() && seg != "." {
            parts.push(seg);
        }
    }
    parts.join("/")
}

/// Returns `true` when `norm_path` touches any segment in [`DEFAULT_PROTECTED_VC_PATHS`].
pub fn is_protected_vc_path(norm_path: &str) -> bool {
    let path = normalize_slash_segments(norm_path);
    if path.is_empty() {
        return false;
    }
    path.split('/')
        .any(|seg| DEFAULT_PROTECTED_VC_PATHS.contains(&seg))
}

/// Returns `true` when `norm_path` matches an entry in `protected` (either by any `/` path
/// segment or, when a protected entry contains `/`, by prefix).
pub fn is_protected_vc_path_with(norm_path: &str, protected: &[String]) -> bool {
    if protected.is_empty() {
        return false;
    }
    let path = normalize_slash_segments(norm_path);
    if path.is_empty() {
        return false;
    }

    for entry in protected {
        let p = normalize_slash_segments(entry);
        if p.is_empty() {
            continue;
        }
        if p.contains('/') {
            if path == p
                || (path.len() > p.len()
                    && path.starts_with(&p)
                    && path.as_bytes()[p.len()] == b'/')
            {
                return true;
            }
        } else if path.split('/').any(|seg| seg == p) {
            return true;
        }
    }
    false
}

/// Structured error category corresponding to Wot server error codes (`cx.vc` §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WotErrorKind {
    NotFound,
    PermissionDenied,
    Conflict,
    Rejected,
    TooLarge,
    Unavailable,
    Other,
}

/// Maps a Wot server error code onto a [`WotErrorKind`].
pub fn map_wot_error_code(code: &str) -> WotErrorKind {
    match code {
        "not_found" | "purged" => WotErrorKind::NotFound,
        "acl_denied" | "grant_denied" => WotErrorKind::PermissionDenied,
        "cas_mismatch" | "ambiguous_prefix" => WotErrorKind::Conflict,
        "check_failed" | "owners_approval_missing" | "waiting_on_parent" => {
            WotErrorKind::Rejected
        }
        "size_limit_exceeded" => WotErrorKind::TooLarge,
        "brain_unreachable" => WotErrorKind::Unavailable,
        _ => WotErrorKind::Other,
    }
}
