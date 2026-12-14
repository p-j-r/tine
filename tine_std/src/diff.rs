use crate::error::{Result, TineError};
use similar::{ChangeTag, TextDiff};

/// Tag for a single line change in a diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffTag {
    Equal,
    Delete,
    Insert,
}

/// A single diff line entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffLine {
    pub tag: DiffTag,
    pub value: String,
}

/// Compute a line-by-line diff between `old` and `new`.
pub fn diff_lines(old: &str, new: &str) -> Vec<DiffLine> {
    let diff = TextDiff::from_lines(old, new);
    diff.iter_all_changes()
        .map(|change| {
            let tag = match change.tag() {
                ChangeTag::Equal => DiffTag::Equal,
                ChangeTag::Delete => DiffTag::Delete,
                ChangeTag::Insert => DiffTag::Insert,
            };
            DiffLine {
                tag,
                value: change.value().to_string(),
            }
        })
        .collect()
}

/// Render a unified diff string between `old` and `new` with headers `old_name` and `new_name`.
pub fn unified_diff(old: &str, new: &str, old_name: &str, new_name: &str) -> String {
    let diff = TextDiff::from_lines(old, new);
    diff.unified_diff()
        .context_radius(3)
        .header(old_name, new_name)
        .to_string()
}

/// Render a unified diff for a file that may be newly added (`old = None`, emitting
/// `--- /dev/null`) or deleted (`new = None`, emitting `+++ /dev/null`).
pub fn unified_diff_file(old: Option<&str>, new: Option<&str>, path: &str) -> String {
    match (old, new) {
        (None, None) => String::new(),
        (None, Some(new_text)) => {
            if new_text.is_empty() {
                format!("--- /dev/null\n+++ b/{path}\n")
            } else {
                unified_diff("", new_text, "/dev/null", &format!("b/{path}"))
            }
        }
        (Some(old_text), None) => {
            if old_text.is_empty() {
                format!("--- a/{path}\n+++ /dev/null\n")
            } else {
                unified_diff(old_text, "", &format!("a/{path}"), "/dev/null")
            }
        }
        (Some(old_text), Some(new_text)) => {
            if old_text == new_text {
                String::new()
            } else {
                unified_diff(old_text, new_text, &format!("a/{path}"), &format!("b/{path}"))
            }
        }
    }
}

/// Render a unified diff for raw file bytes, falling back to a binary marker when either
/// side contains NUL bytes or invalid UTF-8, and emitting `/dev/null` headers for adds/deletes.
pub fn unified_diff_bytes(old: Option<&[u8]>, new: Option<&[u8]>, path: &str) -> String {
    if old == new {
        return String::new();
    }
    fn as_utf8(side: Option<&[u8]>) -> Option<Option<&str>> {
        match side {
            None => Some(None),
            Some(bytes) => {
                if bytes.contains(&0) {
                    None
                } else {
                    std::str::from_utf8(bytes).ok().map(Some)
                }
            }
        }
    }
    match (as_utf8(old), as_utf8(new)) {
        (Some(o), Some(n)) => unified_diff_file(o, n, path),
        _ => {
            let a_hdr = if old.is_some() {
                format!("a/{path}")
            } else {
                "/dev/null".to_string()
            };
            let b_hdr = if new.is_some() {
                format!("b/{path}")
            } else {
                "/dev/null".to_string()
            };
            format!("--- {a_hdr}\n+++ {b_hdr}\nBinary files {a_hdr} and {b_hdr} differ\n")
        }
    }
}

/// Apply a unified diff patch to `base` text cleanly (deterministic line-based patcher).
pub fn apply_patch(base: &str, patch: &str) -> Result<String> {
    let mut base_lines: Vec<String> = base.lines().map(ToString::to_string).collect();
    let mut trailing_newline = base.ends_with('\n');
    let patch_lines: Vec<&str> = patch.lines().collect();
    let mut i = 0usize;
    let mut offset: isize = 0;
    let mut applied_hunk = false;

    while i < patch_lines.len() {
        let line = patch_lines[i];
        if line.starts_with("--- ") || line.starts_with("+++ ") || line.starts_with("diff ") {
            i += 1;
            continue;
        }
        if !line.starts_with("@@") {
            i += 1;
            continue;
        }
        applied_hunk = true;
        let old_start = parse_hunk_old_start(line)?;
        let start_idx = isize::try_from(old_start.saturating_sub(1))
            .map_err(|_| TineError::Patch(format!("hunk start out of range: {old_start}")))?;
        let adjusted = start_idx
            .checked_add(offset)
            .ok_or_else(|| TineError::Patch("hunk cursor arithmetic overflow".into()))?;
        let mut cursor = usize::try_from(adjusted).map_err(|_| {
            TineError::Patch("hunk cursor underflow before start of file".into())
        })?;
        if cursor > base_lines.len() {
            return Err(TineError::Patch(format!(
                "hunk start line {} past end of file ({} lines)",
                cursor + 1,
                base_lines.len()
            )));
        }
        i += 1;
        let mut last_op: Option<char> = None;

        while i < patch_lines.len() && !patch_lines[i].starts_with("@@") {
            let hline = patch_lines[i];
            if hline == r"\ No newline at end of file" {
                match last_op {
                    Some('+') | Some(' ') => {
                        trailing_newline = false;
                    }
                    Some('-') => {
                        if !base_lines.is_empty() && cursor == base_lines.len() {
                            trailing_newline = true;
                        }
                    }
                    _ => {
                        return Err(TineError::Patch(
                            "unexpected '\\ No newline at end of file' marker".into(),
                        ));
                    }
                }
                last_op = None;
                i += 1;
                continue;
            }
            if let Some(rest) = hline.strip_prefix(' ') {
                if base_lines.get(cursor).map(String::as_str) != Some(rest) {
                    return Err(TineError::Patch(format!(
                        "context mismatch at line {}: expected {:?}",
                        cursor + 1,
                        rest
                    )));
                }
                cursor = cursor
                    .checked_add(1)
                    .ok_or_else(|| TineError::Patch("hunk cursor overflow".into()))?;
                last_op = Some(' ');
            } else if let Some(rest) = hline.strip_prefix('-') {
                if base_lines.get(cursor).map(String::as_str) != Some(rest) {
                    return Err(TineError::Patch(format!(
                        "delete mismatch at line {}: expected {:?}",
                        cursor + 1,
                        rest
                    )));
                }
                base_lines.remove(cursor);
                offset = offset
                    .checked_sub(1)
                    .ok_or_else(|| TineError::Patch("hunk offset underflow".into()))?;
                last_op = Some('-');
            } else if let Some(rest) = hline.strip_prefix('+') {
                if cursor > base_lines.len() {
                    return Err(TineError::Patch("insert past end of file".into()));
                }
                base_lines.insert(cursor, rest.to_string());
                cursor = cursor
                    .checked_add(1)
                    .ok_or_else(|| TineError::Patch("hunk cursor overflow".into()))?;
                if cursor == base_lines.len() {
                    trailing_newline = true;
                }
                offset = offset
                    .checked_add(1)
                    .ok_or_else(|| TineError::Patch("hunk offset overflow".into()))?;
                last_op = Some('+');
            } else {
                return Err(TineError::Patch(format!("unexpected patch line: {hline}")));
            }
            i += 1;
        }
    }

    if !applied_hunk && !patch.trim().is_empty() {
        return Err(TineError::Patch("no valid @@ hunks found in patch".into()));
    }

    let mut out = base_lines.join("\n");
    if !base_lines.is_empty() && trailing_newline {
        out.push('\n');
    }
    Ok(out)
}

fn parse_hunk_old_start(header: &str) -> Result<usize> {
    // Format: @@ -old_start[,old_count] +new_start[,new_count] @@
    let after_at = header
        .strip_prefix("@@ -")
        .ok_or_else(|| TineError::Patch(format!("invalid hunk header: {header}")))?;
    let old_part = after_at
        .split_whitespace()
        .next()
        .ok_or_else(|| TineError::Patch(format!("invalid hunk header: {header}")))?;
    let start_str = old_part.split(',').next().unwrap_or(old_part);
    start_str
        .parse::<usize>()
        .map_err(|_| TineError::Patch(format!("invalid hunk start in header: {header}")))
}
