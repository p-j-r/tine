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

/// Returns `true` for Wot/host protected paths (`.wot/`, `.eh/`, `OWNERS`, `protected_paths`).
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

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub mod fs_confinement {
    use crate::error::{Result, TineError};
    use std::fs;
    use std::io::ErrorKind;
    use std::path::{Component, Path, PathBuf};

    /// Walks every existing prefix between canonicalized `root` and `candidate` (and the deepest
    /// existing ancestor when `candidate` does not yet exist) to rule out symlink escapes,
    /// including dangling symlinks pointing outside `root` and prefix traps.
    pub fn verify_path_chain(root: &Path, candidate: &Path) -> Result<()> {
        let root_canon = fs::canonicalize(root).map_err(|_| {
            TineError::PermissionDenied("capability root cannot be resolved".into())
        })?;
        let rel = candidate
            .strip_prefix(root)
            .or_else(|_| candidate.strip_prefix(&root_canon))
            .map_err(|_| TineError::PermissionDenied("path outside capability root".into()))?;

        let mut cur = root_canon.clone();
        for comp in rel.components() {
            match comp {
                Component::CurDir => continue,
                Component::Normal(seg) => cur.push(seg),
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(TineError::PermissionDenied(
                        "path traversal outside capability root is forbidden".into(),
                    ));
                }
            }
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        let canon = fs::canonicalize(&cur).map_err(|_| {
                            TineError::PermissionDenied(
                                "dangling or escaping symlink is forbidden".into(),
                            )
                        })?;
                        if !canon.starts_with(&root_canon) {
                            return Err(TineError::PermissionDenied(
                                "symlink escapes capability root".into(),
                            ));
                        }
                    } else {
                        let canon = fs::canonicalize(&cur)?;
                        if !canon.starts_with(&root_canon) {
                            return Err(TineError::PermissionDenied(
                                "path resolves outside capability root".into(),
                            ));
                        }
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                    if let Some(ancestor) = find_existing_ancestor(&cur, &root_canon) {
                        let canon = fs::canonicalize(ancestor).map_err(|_| {
                            TineError::PermissionDenied(
                                "ancestor symlink cannot be resolved inside capability root".into(),
                            )
                        })?;
                        if !canon.starts_with(&root_canon) {
                            return Err(TineError::PermissionDenied(
                                "parent symlink escapes capability root".into(),
                            ));
                        }
                    }
                    break;
                }
                Err(e) => return Err(e.into()),
            }
        }

        if fs::symlink_metadata(&cur).is_ok() {
            let canon = fs::canonicalize(&cur).map_err(|_| {
                TineError::PermissionDenied("target symlink escapes capability root".into())
            })?;
            if !canon.starts_with(&root_canon) {
                return Err(TineError::PermissionDenied(
                    "symlink escapes capability root".into(),
                ));
            }
        }

        Ok(())
    }

    fn find_existing_ancestor<'a>(p: &'a Path, stop_at: &Path) -> Option<&'a Path> {
        let mut cur = p.parent();
        while let Some(dir) = cur {
            if fs::symlink_metadata(dir).is_ok() {
                return Some(dir);
            }
            if dir == stop_at {
                break;
            }
            cur = dir.parent();
        }
        None
    }

    /// Resolves `norm_rel` strictly inside `base` using component-by-component
    /// [`verify_path_chain`]. When `must_exist` is `true`, also verifies the resolved target exists.
    pub fn resolve_confined_fs(base: &Path, norm_rel: &str, must_exist: bool) -> Result<PathBuf> {
        let norm = super::normalize(norm_rel)?;
        let bytes = norm.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(TineError::PermissionDenied(
                "drive-prefixed paths are forbidden".into(),
            ));
        }
        let candidate = if norm == "." {
            base.to_path_buf()
        } else {
            base.join(&norm)
        };
        verify_path_chain(base, &candidate)?;
        if must_exist {
            fs::metadata(&candidate)?;
        }
        Ok(candidate)
    }
}
