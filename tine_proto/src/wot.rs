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

/// Normalizes a POSIX-style relative path deterministically (collapsing `.` and redundant `/`).
/// Rejects paths containing NUL bytes, leading `/`, or `..` escaping root.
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
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(format!("path escapes capability root: {path}"));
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

/// Returns `true` when `norm_path` touches any segment in [`DEFAULT_PROTECTED_VC_PATHS`].
pub fn is_protected_vc_path(norm_path: &str) -> bool {
    let trimmed = norm_path.trim_start_matches("./");
    trimmed
        .split('/')
        .any(|seg| !seg.is_empty() && seg != "." && DEFAULT_PROTECTED_VC_PATHS.contains(&seg))
}

/// Returns `true` when `norm_path` matches an entry in `protected` (either by any `/` path
/// segment or, when a protected entry contains `/`, by prefix).
pub fn is_protected_vc_path_with(norm_path: &str, protected: &[String]) -> bool {
    if protected.is_empty() {
        return false;
    }
    let trimmed = norm_path.trim_start_matches("./");
    let trimmed_end = trimmed.trim_end_matches('/');
    if trimmed_end.is_empty() || trimmed_end == "." {
        return false;
    }

    for entry in protected {
        let p = entry.trim_start_matches("./").trim_end_matches('/');
        if p.is_empty() || p == "." {
            continue;
        }
        if p.contains('/') {
            if trimmed_end == p
                || (trimmed_end.len() > p.len()
                    && trimmed_end.starts_with(p)
                    && trimmed_end.as_bytes()[p.len()] == b'/')
            {
                return true;
            }
        } else if trimmed_end
            .split('/')
            .any(|seg| !seg.is_empty() && seg != "." && seg == p)
        {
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
