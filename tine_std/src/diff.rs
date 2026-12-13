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

/// Apply a unified diff patch to `base` text cleanly (deterministic line-based patcher).
pub fn apply_patch(base: &str, patch: &str) -> Result<String> {
    let mut base_lines: Vec<String> = base.lines().map(ToString::to_string).collect();
    let trailing_newline = base.ends_with('\n');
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
        let mut cursor = ((old_start.saturating_sub(1)) as isize + offset)
            .max(0) as usize;
        i += 1;

        while i < patch_lines.len() && !patch_lines[i].starts_with("@@") {
            let hline = patch_lines[i];
            if hline == r"\ No newline at end of file" {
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
                cursor += 1;
            } else if let Some(rest) = hline.strip_prefix('-') {
                if base_lines.get(cursor).map(String::as_str) != Some(rest) {
                    return Err(TineError::Patch(format!(
                        "delete mismatch at line {}: expected {:?}",
                        cursor + 1,
                        rest
                    )));
                }
                base_lines.remove(cursor);
                offset -= 1;
            } else if let Some(rest) = hline.strip_prefix('+') {
                if cursor > base_lines.len() {
                    return Err(TineError::Patch("insert past end of file".into()));
                }
                base_lines.insert(cursor, rest.to_string());
                cursor += 1;
                offset += 1;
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
    if (trailing_newline || !base_lines.is_empty()) && (!base.is_empty() || !out.is_empty()) {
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
